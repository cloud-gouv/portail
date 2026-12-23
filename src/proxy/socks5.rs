use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use fast_socks5::{
    ReplyError, Socks5Command, SocksError, client::Socks5Stream, server::Socks5ServerProtocol,
    util::target_addr::AddrError,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::{Instant, timeout},
};
use tokio_rustls::TlsStream;
use tracing::{debug, error, info, warn};

use crate::{
    backend_routing::{self, ACLDecision, BackendOutcome},
    config::KnownBackend,
    dns::{DnsError, HappyEyeballsError, happy_eyeballs_connect},
    proxy::{
        ProxyRuntime,
        context::{OwnedRequestContext, TargetContext},
        target::{TargetAuthority, TargetState},
        tunnel::{TunnelContext, TunnelProtocol, serve_tunnel},
    },
};

#[allow(clippy::large_enum_variant)]
pub enum OutboundSock5Stream {
    Tls(Socks5Stream<TlsStream<TcpStream>>),
    Plain(Socks5Stream<TcpStream>),
}

enum Decision {
    TerminateWithError(ReplyError),
    RedirectDestination(TargetAuthority),
    Continue,
}

fn map_acl_decision(
    decision: ACLDecision,
    start: Instant,
    target_context: &TargetContext,
) -> Result<Decision, fast_socks5::SocksError> {
    match decision {
        ACLDecision::InternalError => Ok(Decision::TerminateWithError(ReplyError::GeneralFailure)),

        ACLDecision::Deny => {
            info!(
                subsystem = "proxy_access",
                target_context = ?target_context,
                duration_us = start.elapsed().as_micros(),
                "SOCKS5 request blocked due to ACL"
            );

            Ok(Decision::TerminateWithError(
                ReplyError::ConnectionNotAllowed,
            ))
        }

        ACLDecision::Redirect(target) => {
            info!(
                subsystem = "proxy_access",
                target_context = ?target_context,
                redirected_to = %target,
                duration_us = start.elapsed().as_micros(),
                "SOCKS5 request redirected due to ACL"
            );

            let Some(host) = target.host().map(str::to_owned) else {
                error!(
                    subsystem = "proxy_errors",
                    redirected_to = %target,
                    "ACL redirect target has no host, refusing the redirect"
                );

                return Ok(Decision::TerminateWithError(ReplyError::GeneralFailure));
            };

            // FIXME: the default port should account for the redirect scheme.
            let port = target.port_u16().unwrap_or(80);
            let redirect = TargetAuthority::from_host_port(&host, port)
                .map_err(|_| SocksError::ReplyError(ReplyError::GeneralFailure))?;

            Ok(Decision::RedirectDestination(redirect))
        }

        ACLDecision::Allow => Ok(Decision::Continue),
    }
}

// TODO: better error type
pub async fn connect_to_backend(
    backend: &KnownBackend,
    final_address: &TargetAuthority,
    rt: Arc<ProxyRuntime>,
) -> Result<OutboundSock5Stream, SocksError> {
    let config = fast_socks5::client::Config::default();
    let (target_addr, target_port) = final_address.host_and_port();

    if backend.identity_aware {
        debug!("Backend is identity-aware, establishing a TLS connection to the backend first");
        let domain = backend.tls_server_name.clone();
        let target_socket = TcpStream::connect(backend.target_address).await?;
        let stream = crate::proxy::client_tls::connect_using_tls_auth(
            target_socket,
            domain,
            rt.state.clone(),
            vec![],
        )
        .await?;

        Ok(OutboundSock5Stream::Tls(
            Socks5Stream::use_stream(stream, None, config).await?,
        ))
    } else {
        debug!(
            subsystem = "proxy_access",
            "Backend is not identity-aware, establishing a plain SOCKS5 connection to the backend"
        );
        Ok(OutboundSock5Stream::Plain(
            Socks5Stream::connect(backend.target_address, target_addr, target_port, config).await?,
        ))
    }
}

pub async fn route_to_backend<S: AsyncRead + Unpin + AsyncWrite + Send + 'static>(
    rt: Arc<ProxyRuntime>,
    tunnel_ctx: &TunnelContext,
    outbound_stream: OutboundSock5Stream,
    protocol: Socks5ServerProtocol<S, fast_socks5::server::states::CommandRead>,
) -> Result<(), SocksError> {
    let inner = protocol
        .reply_success(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0))
        .await?;

    match outbound_stream {
        OutboundSock5Stream::Tls(stream) => serve_tunnel(rt, tunnel_ctx, inner, stream)
            .await
            .map_err(SocksError::Io),
        OutboundSock5Stream::Plain(stream) => serve_tunnel(rt, tunnel_ctx, inner, stream)
            .await
            .map_err(SocksError::Io),
    }
}

#[tracing::instrument(skip_all, fields(trace_id = %ctx.trace_id, client_address = %ctx.client_address, subsystem = "proxy_access"))]
pub async fn serve_socks5<S: AsyncRead + Unpin + AsyncWrite + Send + 'static>(
    rt: Arc<ProxyRuntime>,
    ctx: OwnedRequestContext,
    socket: S,
) -> Result<(), SocksError> {
    let start = Instant::now();

    let handshake = Socks5ServerProtocol::accept_no_auth(socket);

    let (proto, cmd, target_addr) = timeout(rt.settings.handshake_timeout, async {
        let proto = handshake.await?;
        proto.read_command().await
    })
    .await
    .map_err(|_| {
        warn!(subsystem = "proxy_access", "SOCKS5 handshake timed out");

        SocksError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "SOCKS5 handshake timed out",
        ))
    })??;

    debug!(
        subsystem = "proxy_access",
        target_addr = %target_addr,
        duration_ms = %start.elapsed().as_millis(),
        "SOCKS5 target address obtained"
    );
    let start = Instant::now();

    let target_context = TargetContext {
        initial_target: target_addr.clone().into(),
    };

    let target = match &target_context.initial_target {
        crate::proxy::context::TargetAddr::Domain(host, port) => {
            TargetAuthority::from_host_port(host, *port)
        }
        crate::proxy::context::TargetAddr::IP(address) => {
            TargetAuthority::from_socket_addr(*address)
        }
    };

    let target = match target {
        Ok(target) => target,
        Err(error) => {
            error!(
                subsystem = "proxy_errors",
                "Hostname cannot be normalized to ASCII, terminating connection: {error}"
            );
            proto.reply_error(&ReplyError::ConnectionNotAllowed).await?;
            return Err(ReplyError::ConnectionNotAllowed.into());
        }
    };

    let mut ctx = ctx;
    ctx.acl_ctx.insert(
        "proxy.protocol".to_owned(),
        crate::acl::ast::OwnedConcreteOperand::String("socks5".to_owned()),
    );
    ctx.acl_ctx.insert(
        "tunnel.protocol".to_owned(),
        crate::acl::ast::OwnedConcreteOperand::String("socks5".to_owned()),
    );

    let mut state = TargetState::new(
        TargetAuthority::from_target_addr(&target_context.initial_target)
            .unwrap_or_else(|| target.clone()),
    );
    state.seed_acl_context(&mut ctx);

    // TODO: enable UDP ASSOCIATE once ACL rules are evaluated on each UDP packet
    if cmd != Socks5Command::TCPConnect {
        info!(
            subsystem = "proxy_errors",
            command = ?cmd,
            "Unsupported SOCKS5 command received, terminating connection"
        );
        proto.reply_error(&ReplyError::CommandNotSupported).await?;
        return Err(ReplyError::CommandNotSupported.into());
    }

    if cmd == Socks5Command::TCPConnect {
        ctx.acl_ctx.insert(
            "proxy.cmd".to_owned(),
            crate::acl::ast::OwnedConcreteOperand::String("tcp_connect".to_owned()),
        );
    }

    if cmd == Socks5Command::UDPAssociate {
        ctx.acl_ctx.insert(
            "proxy.cmd".to_owned(),
            crate::acl::ast::OwnedConcreteOperand::String("udp_associate".to_owned()),
        );
    }

    debug!(
        subsystem = "proxy_access",
        command = ?cmd,
        "SOCKS5 command allowed"
    );

    let (mut backends, acl) = match backend_routing::build_backend_chain(&rt, &mut ctx).await {
        (Some(b), acl) => (b, acl),
        (None, _) => {
            proto.reply_error(&ReplyError::GeneralFailure).await?;
            return Ok(());
        }
    };

    let decision = {
        let local = ctx.as_local();
        backend_routing::assess_request(&local, &acl)
    };

    match map_acl_decision(decision, start, &target_context)? {
        Decision::TerminateWithError(error) => {
            proto.reply_error(&error).await?;
            return Ok(());
        }
        Decision::RedirectDestination(tgt_addr) => {
            state.target = tgt_addr;
            state.seed_acl_context(&mut ctx);
        }
        Decision::Continue => {}
    }

    info!(
        subsystem = "proxy_access",
        duration_us = start.elapsed().as_micros(),
        "SOCKS5 request allowed due to ACL"
    );

    let tunnel_ctx = TunnelContext::new(
        ctx.trace_id,
        ctx.client_address,
        state.target.clone(),
        ctx.client_transport,
        TunnelProtocol::Socks5,
        ctx.acl_ctx.clone(),
    );

    let start = Instant::now();
    match backend_routing::try_backends(
        &mut backends,
        &state.target.to_string(),
        rt.settings.connect_timeout,
        |backend, _target| {
            let rt = Arc::clone(&rt);
            let final_addr = state.target.clone();
            async move {
                BackendOutcome::from_result_retry(
                    connect_to_backend(&backend, &final_addr, rt).await,
                )
            }
        },
    )
    .await
    {
        Some(Ok((stream, _backend))) => {
            let start = Instant::now();
            route_to_backend(rt.clone(), &tunnel_ctx, stream, proto).await?;
            debug!(
                subsystem = "proxy_access",
                duration_ms = start.elapsed().as_millis(),
                "SOCKS5 request finished"
            );

            return Ok(());
        }

        Some(Err(err)) => {
            warn!(
                subsystem = "proxy_errors",
                err = %err,
                "BUG: SOCKS5 connection should never produces fatal outcomes"
            );
        }

        // Move on to direct exit.
        None => {}
    }

    // Direct exit: if we get there, this means that we did not have any backend at all.
    {
        debug!(
            subsystem = "proxy_access",
            duration_ms = start.elapsed().as_millis(),
            "No backend, terminating the connection ourself"
        );

        let start = Instant::now();

        backend_routing::mark_direct_exit(&mut ctx);

        let decision = {
            let local = ctx.as_local();
            backend_routing::assess_request(&local, &acl)
        };

        match map_acl_decision(decision, start, &target_context)? {
            Decision::TerminateWithError(error) => {
                proto.reply_error(&error).await?;
                return Ok(());
            }
            Decision::RedirectDestination(tgt_addr) => {
                state.target = tgt_addr;
                state.seed_acl_context(&mut ctx);
            }
            Decision::Continue => {}
        }

        info!(
            subsystem = "proxy_access",
            duration_us = start.elapsed().as_micros(),
            "SOCKS5 request allowed due to ACL (direct exit)"
        );

        let start = Instant::now();
        match (cmd, rt.settings.public_address) {
            (Socks5Command::TCPConnect, _) => {
                let (host, port) = state.target.host_and_port();
                let (stream, resolved_addr) = happy_eyeballs_connect(
                    &rt.dns,
                    &host,
                    port,
                    rt.settings.connect_timeout,
                    rt.settings.tcp_nodelay,
                )
                .await
                .map_err(|err| {
                    warn!(
                        subsystem = "proxy_errors",
                        host = %host,
                        port = %port,
                        duration_ms = start.elapsed().as_millis(),
                        "SOCKS5 Happy Eyeballs connection failed: {err}",
                    );
                    match err {
                        HappyEyeballsError::Dns(dns_err) => match dns_err {
                            DnsError::LookupFailed { source, .. } => {
                                SocksError::AddrError(AddrError::DNSResolutionFailed(source))
                            }
                            DnsError::TimedOut { .. } => SocksError::AddrError(
                                AddrError::DNSResolutionFailed(std::io::Error::other(dns_err)),
                            ),
                            DnsError::NoRecords { .. } => {
                                SocksError::AddrError(AddrError::NoDNSRecords)
                            }
                        },
                        HappyEyeballsError::AllFailed { .. }
                        | HappyEyeballsError::NoAddresses { .. } => {
                            SocksError::ReplyError(ReplyError::HostUnreachable)
                        }
                    }
                })?;

                debug!(
                    subsystem = "proxy_access",
                    target_addr = %resolved_addr,
                    duration_ms = start.elapsed().as_millis(),
                    "SOCKS5 Happy Eyeballs connection established"
                );

                let inner = proto
                    .reply_success(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0))
                    .await?;
                let direct_ctx = TunnelContext::new(
                    ctx.trace_id,
                    ctx.client_address,
                    state.target.clone(),
                    ctx.client_transport,
                    TunnelProtocol::Socks5,
                    ctx.acl_ctx.clone(),
                );
                serve_tunnel(rt.clone(), &direct_ctx, inner, stream)
                    .await
                    .map_err(SocksError::Io)?;
            }

            // TODO: enable with ACL rules evaluation
            // (Socks5Command::UDPAssociate, Some(public_address)) => {
            // TODO: fast_socks5 does its own DNS resolution on each UDP packet using the system resolver.
            // https://github.com/dizda/fast-socks5/blob/acb847616ec44b6c2d6cdaddeba090d18c6c5d5c/src/server.rs#L1245
            //    fast_socks5::server::run_udp_proxy(proto, &final_addr, None, public_address, None)
            //        .await?;
            //}
            _ => {
                proto.reply_error(&ReplyError::CommandNotSupported).await?;
                return Err(ReplyError::CommandNotSupported.into());
            }
        }
        debug!(
            subsystem = "proxy_access",
            duration_ms = start.elapsed().as_millis(),
            "SOCKS5 request finished"
        );
    }

    Ok(())
}
