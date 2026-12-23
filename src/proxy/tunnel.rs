//! Shared tunnel decision point for HTTP CONNECT and SOCKS5.

use std::{io, net::SocketAddr, sync::Arc};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::proxy::{
    ProxyRuntime,
    context::ClientTransport,
    inner_http,
    stream::PrefixedStream,
    target::TargetAuthority,
    termination::{ApplicationProtocol, InnerPayload, TerminationAction, classify_inner_payload},
};

const PEEK_LIMIT: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelProtocol {
    Http,
    Socks5,
}

impl TunnelProtocol {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TunnelContext {
    pub trace_id: Uuid,
    pub client_address: SocketAddr,
    pub target: TargetAuthority,
    pub transport: ClientTransport,
    pub protocol: TunnelProtocol,
    pub acl_ctx: crate::acl::OwnedEvaluationContext,
}

impl TunnelContext {
    pub(crate) fn new(
        trace_id: Uuid,
        client_address: SocketAddr,
        target: TargetAuthority,
        transport: ClientTransport,
        protocol: TunnelProtocol,
        acl_ctx: crate::acl::OwnedEvaluationContext,
    ) -> Self {
        Self {
            trace_id,
            client_address,
            target,
            transport,
            protocol,
            acl_ctx,
        }
    }
}

#[tracing::instrument(skip_all, fields(
    trace_id = %ctx.trace_id,
    client_address = %ctx.client_address,
    tunnel_protocol = ctx.protocol.as_str(),
    tunnel_transport = ctx.transport.as_str(),
    tunnel_host = ctx.target.host.as_str(),
    tunnel_port = ctx.target.port,
))]
pub(crate) async fn serve_tunnel<C, O>(
    rt: Arc<ProxyRuntime>,
    ctx: &TunnelContext,
    client: C,
    origin: O,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    O: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let termination = rt.state.read().await.termination.clone();

    let Some(rule) = termination.resolve(&ctx.target.host) else {
        return copy_tunnel(client, origin).await;
    };

    match rule.action() {
        TerminationAction::Pass => copy_tunnel(client, origin).await,
        TerminationAction::Deny => {
            info!(
                subsystem = "proxy_access",
                termination_rule = rule.name(),
                tunnel_host = ctx.target.host.as_str(),
                tunnel_port = ctx.target.port,
                "Termination policy denied the tunnel"
            );
            Ok(())
        }
        TerminationAction::Terminate => {
            let mut client = PrefixedStream::with_limit(client, PEEK_LIMIT);
            let payload = match timeout(
                rt.settings.handshake_timeout,
                classify_inner_payload(&mut client),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => {
                    warn!(
                        subsystem = "proxy_access",
                        termination_rule = rule.name(),
                        tunnel_host = ctx.target.host.as_str(),
                        tunnel_port = ctx.target.port,
                        "Inner payload classification timed out"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "inner payload classification timed out",
                    ));
                }
            };

            let protocol = match &payload {
                InnerPayload::Tls(info) => {
                    debug!(
                        inner_sni = ?info.server_name_indication,
                        "Inner TLS payload detected"
                    );
                    Some(ApplicationProtocol::Https)
                }
                InnerPayload::Http1 | InnerPayload::Http2 => Some(ApplicationProtocol::Http),
                InnerPayload::Other => None,
            };

            if let Some(protocol) = protocol {
                debug!(
                    inner_allowed = rule.allows(protocol),
                    "Termination policy matched the inner payload"
                );
            }

            if matches!(payload, InnerPayload::Http1) && rule.allows(ApplicationProtocol::Http) {
                return inner_http::serve_http1(rt, ctx.clone(), client, origin, "http").await;
            }

            error!(
                subsystem = "proxy_errors",
                termination_rule = rule.name(),
                tunnel_host = ctx.target.host.as_str(),
                tunnel_port = ctx.target.port,
                "Inner termination is not implemented for this payload. Closing the tunnel."
            );
            Err(io::Error::other("inner termination is not implemented"))
        }
    }
}

async fn copy_tunnel<C, O>(mut client: C, mut origin: O) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    let (n_bytes_sent, n_bytes_recv) =
        tokio::io::copy_bidirectional(&mut client, &mut origin).await?;

    info!(
        subsystem = "proxy_access",
        n_bytes_sent = %n_bytes_sent,
        n_bytes_recv = %n_bytes_recv,
        "Tunnel finished"
    );

    Ok(())
}
