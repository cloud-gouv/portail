//! HTTP/1.1 handling for terminated cleartext tunnels.

use std::collections::HashSet;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, Request, Response, StatusCode, Uri, header, uri::Authority};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{Method, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
};
use tracing::{debug, warn};

use crate::{
    acl::ast::OwnedConcreteOperand,
    backend_routing::{self, ACLDecision},
    proxy::{
        ProxyRuntime, context::LocalRequestContext, target::TargetAuthority, tunnel::TunnelContext,
    },
};

type ResponseBody = BoxBody<Bytes, hyper::Error>;

pub(crate) async fn serve_http1<C, O>(
    rt: Arc<ProxyRuntime>,
    ctx: TunnelContext,
    client: C,
    origin: O,
    scheme: &'static str,
) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    O: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(origin))
        .await
        .map_err(std::io::Error::other)?;

    let connection_task = tokio::spawn(async move {
        if let Err(error) = connection.await {
            debug!(
                subsystem = "proxy_access",
                "Origin HTTP/1.1 connection ended: {error}"
            );
        }
    });

    let sender = Arc::new(Mutex::new(sender));
    let service = service_fn(move |request: Request<Incoming>| {
        handle_request(rt.clone(), ctx.clone(), sender.clone(), request, scheme)
    });

    let result = http1::Builder::new()
        .serve_connection(TokioIo::new(client), service)
        .await
        .map_err(std::io::Error::other);
    connection_task.abort();
    result
}

/// Build the ACL context for an inner request.
///
/// Outer tunnel variables, including `proxy.protocol` and `tunnel.*`, are
/// preserved unchanged.
fn inner_context(
    ctx: &TunnelContext,
    scheme: &str,
    method: &str,
    path: &str,
    query: &str,
    http_version: &str,
) -> crate::acl::OwnedEvaluationContext {
    let host = ctx.target.host.as_str().to_owned();
    let port = ctx.target.port;
    let mut inner = ctx.acl_ctx.clone();

    for (name, value) in [
        ("inner.protocol", "http"),
        ("inner.host", host.as_str()),
        ("inner.method", method),
        ("inner.path", path),
        ("inner.query", query),
        ("inner.scheme", scheme),
        ("inner.http.version", http_version),
    ] {
        inner.insert(
            name.to_owned(),
            OwnedConcreteOperand::String(value.to_owned()),
        );
    }

    inner.insert(
        "inner.port".to_owned(),
        OwnedConcreteOperand::Number(port.into()),
    );

    inner
}

async fn handle_request(
    rt: Arc<ProxyRuntime>,
    ctx: TunnelContext,
    sender: Arc<Mutex<hyper::client::conn::http1::SendRequest<Incoming>>>,
    request: Request<Incoming>,
    scheme: &'static str,
) -> Result<Response<ResponseBody>, hyper::Error> {
    if request.method() == Method::CONNECT {
        return Ok(status_response(StatusCode::METHOD_NOT_ALLOWED));
    }

    if is_upgrade_request(&request) {
        return Ok(status_response(StatusCode::NOT_IMPLEMENTED));
    }

    let Some(host) = request_host(&request, ctx.target.port) else {
        return Ok(status_response(StatusCode::BAD_REQUEST));
    };

    if !target_matches(&host, &ctx.target) {
        warn!(
            subsystem = "proxy_errors",
            expected_host = ctx.target.host.as_str(),
            expected_port = ctx.target.port,
            actual_host = host.host.as_str(),
            actual_port = host.port,
            "Inner request host does not match the tunnel target"
        );
        return Ok(status_response(StatusCode::MISDIRECTED_REQUEST));
    }

    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or_default().to_owned();

    let inner = inner_context(&ctx, scheme, &method, &path, &query, "h1.1");
    let local = LocalRequestContext {
        client_address: &ctx.client_address,
        trace_id: ctx.trace_id,
        acl_ctx: inner.fork(),
    };

    let acl = rt.state.read().await.acl_rules.clone();
    match backend_routing::assess_request(&local, &acl) {
        ACLDecision::Allow => {}
        ACLDecision::Deny => return Ok(status_response(StatusCode::FORBIDDEN)),
        ACLDecision::Redirect(target) => {
            return Ok(redirect_response(target.to_string().as_str()));
        }
        ACLDecision::InternalError => {
            return Ok(status_response(StatusCode::INTERNAL_SERVER_ERROR));
        }
    }

    let Some(path_and_query) = request.uri().path_and_query() else {
        return Ok(status_response(StatusCode::BAD_REQUEST));
    };

    let uri: Uri = match path_and_query.as_str().parse() {
        Ok(uri) => uri,
        Err(_) => return Ok(status_response(StatusCode::BAD_REQUEST)),
    };

    let (mut parts, body) = request.into_parts();
    parts.uri = uri;
    strip_hop_by_hop(&mut parts.headers);

    if !parts.headers.contains_key(header::HOST)
        && let Ok(value) = header::HeaderValue::from_str(&ctx.target.to_string())
    {
        parts.headers.insert(header::HOST, value);
    }

    let upstream = Request::from_parts(parts, body);
    let mut sender = sender.lock().await;
    match sender.send_request(upstream).await {
        Ok(response) => {
            let (parts, body) = response.into_parts();
            Ok(Response::from_parts(parts, body.boxed()))
        }
        Err(error) => {
            warn!(subsystem = "proxy_errors", "Origin request failed: {error}");
            Ok(status_response(StatusCode::BAD_GATEWAY))
        }
    }
}

fn request_host<B>(request: &Request<B>, default_port: u16) -> Option<TargetAuthority> {
    let authority = match request.uri().authority() {
        Some(authority) => authority.clone(),
        None => {
            let value = request.headers().get(header::HOST)?;
            value.to_str().ok()?.parse::<Authority>().ok()?
        }
    };

    TargetAuthority::parse(&authority, default_port).ok()
}

fn target_matches(actual: &TargetAuthority, expected: &TargetAuthority) -> bool {
    actual.host == expected.host && actual.port == expected.port
}

fn is_upgrade_request<B>(request: &Request<B>) -> bool {
    request.headers().contains_key(header::UPGRADE)
        || connection_tokens(request.headers()).contains("upgrade")
}

fn connection_tokens(headers: &HeaderMap) -> HashSet<String> {
    let mut tokens = HashSet::new();

    for value in headers
        .get_all(header::CONNECTION)
        .iter()
        .chain(headers.get_all("proxy-connection").iter())
    {
        let Ok(value) = value.to_str() else {
            continue;
        };

        for token in value.split(',') {
            let token = token.trim();
            if !token.is_empty() {
                tokens.insert(token.to_ascii_lowercase());
            }
        }
    }

    tokens
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let nominated = connection_tokens(headers);
    let to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_hop_by_hop(name) || nominated.contains(name.as_str()))
        .cloned()
        .collect();

    for name in to_remove {
        headers.remove(name);
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn status_response(status: StatusCode) -> Response<ResponseBody> {
    let mut response = Response::new(
        Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    response
}

fn redirect_response(location: &str) -> Response<ResponseBody> {
    let Ok(value) = header::HeaderValue::from_str(location) else {
        return status_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut response = status_response(StatusCode::FOUND);
    response.headers_mut().insert(header::LOCATION, value);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        acl::OwnedEvaluationContext,
        proxy::{context::ClientTransport, tunnel::TunnelProtocol},
    };
    use uuid::Uuid;

    fn tunnel_context(target: TargetAuthority, acl_ctx: OwnedEvaluationContext) -> TunnelContext {
        TunnelContext::new(
            Uuid::new_v4(),
            "127.0.0.1:12345".parse().unwrap(),
            target,
            ClientTransport::Plaintext,
            TunnelProtocol::Socks5,
            acl_ctx,
        )
    }

    fn string_var(ctx: &mut crate::acl::EvaluationContext<'_>, name: &str) -> Option<String> {
        match ctx.resolve_variable(name) {
            Some(crate::acl::ast::ConcreteOperand::String(value)) => Some(value.to_owned()),
            _ => None,
        }
    }

    fn number_var(ctx: &mut crate::acl::EvaluationContext<'_>, name: &str) -> Option<i64> {
        match ctx.resolve_variable(name) {
            Some(crate::acl::ast::ConcreteOperand::Number(value)) => Some(value),
            _ => None,
        }
    }

    #[test]
    fn inner_context_preserves_outer_proxy_protocol() {
        let mut acl_ctx = OwnedEvaluationContext::empty();
        acl_ctx.insert(
            "proxy.protocol".to_owned(),
            OwnedConcreteOperand::String("socks5".to_owned()),
        );
        acl_ctx.insert(
            "tunnel.protocol".to_owned(),
            OwnedConcreteOperand::String("socks5".to_owned()),
        );
        let ctx = tunnel_context(
            TargetAuthority::from_host_port("good.example.com", 8080).unwrap(),
            acl_ctx,
        );

        let inner = inner_context(&ctx, "http", "GET", "/path", "a=1", "h1.1");
        let mut inner = inner.fork();

        assert_eq!(
            string_var(&mut inner, "proxy.protocol").as_deref(),
            Some("socks5")
        );
        assert_eq!(
            string_var(&mut inner, "tunnel.protocol").as_deref(),
            Some("socks5")
        );
        assert_eq!(
            string_var(&mut inner, "inner.protocol").as_deref(),
            Some("http")
        );
        assert_eq!(
            string_var(&mut inner, "inner.host").as_deref(),
            Some("good.example.com")
        );
        assert_eq!(number_var(&mut inner, "inner.port"), Some(8080));
        assert_eq!(
            string_var(&mut inner, "inner.path").as_deref(),
            Some("/path")
        );
        assert_eq!(
            string_var(&mut inner, "host").as_deref(),
            Some("good.example.com")
        );
    }

    #[test]
    fn rejects_mismatched_host_and_port() {
        let target = TargetAuthority::from_host_port("good.example.com", 8080).unwrap();
        let same_host_other_port =
            TargetAuthority::from_host_port("good.example.com", 9090).unwrap();
        let other_host = TargetAuthority::from_host_port("evil.example.com", 8080).unwrap();

        assert!(target_matches(
            &TargetAuthority::parse(&"good.example.com:8080".parse::<Authority>().unwrap(), 80)
                .unwrap(),
            &target
        ));
        assert!(!target_matches(&same_host_other_port, &target));
        assert!(!target_matches(&other_host, &target));
    }

    #[test]
    fn strips_dynamic_hop_by_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, "keep-alive, x-remove".parse().unwrap());
        headers.insert("keep-alive", "timeout=5".parse().unwrap());
        headers.insert("x-remove", "secret".parse().unwrap());
        headers.insert("x-keep", "value".parse().unwrap());

        strip_hop_by_hop(&mut headers);

        assert!(!headers.contains_key(header::CONNECTION));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("x-remove"));
        assert_eq!(headers.get("x-keep").unwrap(), "value");
    }
}
