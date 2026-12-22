//! Runtime termination policy for inner tunnel payloads.

use std::io;
use std::sync::Arc;

use regex::Regex;
use tokio_rustls::rustls::ServerConfig;

use crate::proxy::{
    host::CanonicalHost,
    protocols::{self, DetectedProtocol, DetectionError, HttpVersion, tls::TlsInfo},
    stream::PrefixedStream,
};

/// Application protocol carried inside a proxied tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationProtocol {
    Http,
    Https,
}

/// What to do when a termination rule matches a tunnel target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TerminationAction {
    #[default]
    Terminate,
    Pass,
    Deny,
}

/// Runtime host matcher. Matchers are constructed directly by the caller;
/// parsing configuration syntax and building regexes belongs to the
/// configuration layer.
#[derive(Debug, Clone)]
pub enum HostMatcher {
    Host(CanonicalHost),
    Glob(Regex),
}

impl HostMatcher {
    fn is_match(&self, host: &str) -> bool {
        match self {
            Self::Host(value) => value.as_str() == host,
            Self::Glob(regex) => regex.is_match(host),
        }
    }
}

/// One compiled runtime termination rule.
#[derive(Debug)]
pub struct TerminationHost {
    name: String,
    matcher: HostMatcher,
    action: TerminationAction,
    server_config: Option<Arc<ServerConfig>>,
}

impl TerminationHost {
    pub fn new(name: impl Into<String>, matcher: HostMatcher, action: TerminationAction) -> Self {
        Self {
            name: name.into(),
            matcher,
            action,
            server_config: None,
        }
    }

    pub fn with_server_config(mut self, server_config: Arc<ServerConfig>) -> Self {
        self.server_config = Some(server_config);
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn action(&self) -> TerminationAction {
        self.action
    }

    pub fn allows(&self, protocol: ApplicationProtocol) -> bool {
        match protocol {
            ApplicationProtocol::Https => self.server_config.is_some(),
            ApplicationProtocol::Http => true,
        }
    }

    pub fn server_config(&self) -> Option<&Arc<ServerConfig>> {
        self.server_config.as_ref()
    }
}

/// Ordered termination policy. The first matching host wins.
#[derive(Debug, Default)]
pub struct TerminationPolicy {
    hosts: Vec<Arc<TerminationHost>>,
}

impl TerminationPolicy {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn new(hosts: impl IntoIterator<Item = TerminationHost>) -> Self {
        Self {
            hosts: hosts.into_iter().map(Arc::new).collect(),
        }
    }

    pub fn host_count(&self) -> usize {
        self.hosts.len()
    }

    pub fn resolve(&self, host: &CanonicalHost) -> Option<Arc<TerminationHost>> {
        self.hosts
            .iter()
            .find(|rule| rule.matcher.is_match(host.as_str()))
            .cloned()
    }
}

#[derive(Debug, Clone)]
pub enum InnerPayload {
    Tls(TlsInfo),
    Http1,
    Http2,
    Other,
}

pub async fn classify_inner_payload<IO>(stream: &mut PrefixedStream<IO>) -> io::Result<InnerPayload>
where
    IO: tokio::io::AsyncRead + Unpin,
{
    loop {
        let buffered = stream.buffered().len();

        match protocols::classify_wire_protocol(stream.buffered()) {
            Ok(DetectedProtocol::Tls(info)) => return Ok(InnerPayload::Tls(info)),
            Ok(DetectedProtocol::PlaintextHttp(HttpVersion::Http1_1)) => {
                return Ok(InnerPayload::Http1);
            }
            Ok(DetectedProtocol::PlaintextHttp(HttpVersion::Http2_0)) => {
                return Ok(InnerPayload::Http2);
            }
            Ok(_) => return Ok(InnerPayload::Other),
            Err(DetectionError::Inconclusive) => return Ok(InnerPayload::Other),
            Err(DetectionError::MoreDataRequired(additional)) => {
                let target = match additional {
                    Some(additional) => buffered.saturating_add(additional),
                    None => buffered.saturating_add(1),
                };

                if target <= buffered || target > stream.limit() {
                    return Ok(InnerPayload::Other);
                }

                stream.fill(target).await?;
                if stream.buffered().len() == buffered {
                    return Ok(InnerPayload::Other);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(value: &str) -> CanonicalHost {
        CanonicalHost::parse(value).unwrap()
    }

    #[tokio::test]
    async fn classifies_cleartext_http() {
        use tokio::io::AsyncWriteExt;

        let (mut peer, inner) = tokio::io::duplex(64);
        peer.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();

        let mut stream = PrefixedStream::with_limit(inner, 16 * 1024);
        let payload = classify_inner_payload(&mut stream).await.unwrap();
        assert!(matches!(payload, InnerPayload::Http1));
    }

    #[tokio::test]
    async fn classifies_other_payloads() {
        use tokio::io::AsyncWriteExt;

        let (mut peer, inner) = tokio::io::duplex(64);
        peer.write_all(b"SSH-2.0-OpenSSH_9.0\r\n").await.unwrap();

        let mut stream = PrefixedStream::with_limit(inner, 16 * 1024);
        let payload = classify_inner_payload(&mut stream).await.unwrap();
        assert!(matches!(payload, InnerPayload::Other));
    }

    #[tokio::test]
    async fn inconclusive_payload_returns_other_without_waiting_for_the_limit() {
        use tokio::io::AsyncWriteExt;

        let (mut peer, inner) = tokio::io::duplex(64);
        peer.write_all(&[b'X'; 32]).await.unwrap();

        let mut stream = PrefixedStream::with_limit(inner, 16 * 1024);
        let payload = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            classify_inner_payload(&mut stream),
        )
        .await
        .expect("classification must not wait for the peek limit")
        .unwrap();
        assert!(matches!(payload, InnerPayload::Other));
        drop(peer);
    }

    #[test]
    fn exact_matches_only_literal_host() {
        let policy = TerminationPolicy::new([TerminationHost::new(
            "corp",
            HostMatcher::Host(host("corp.example.com")),
            TerminationAction::Terminate,
        )]);

        assert!(policy.resolve(&host("corp.example.com")).is_some());
        assert!(policy.resolve(&host("www.corp.example.com")).is_none());
    }

    #[test]
    fn glob_matches_supplied_regex() {
        let policy = TerminationPolicy::new([TerminationHost::new(
            "corp",
            HostMatcher::Glob(Regex::new(r"^[^.]+\.corp\.example\.com$").unwrap()),
            TerminationAction::Terminate,
        )]);

        assert!(policy.resolve(&host("app.corp.example.com")).is_some());
        assert!(policy.resolve(&host("corp.example.com")).is_none());
        assert!(policy.resolve(&host("a.b.corp.example.com")).is_none());
    }

    #[test]
    fn first_matching_rule_wins() {
        let policy = TerminationPolicy::new([
            TerminationHost::new(
                "exempt",
                HostMatcher::Host(host("vault.corp.example.com")),
                TerminationAction::Pass,
            ),
            TerminationHost::new(
                "corp",
                HostMatcher::Glob(Regex::new(r"^[^.]+\.corp\.example\.com$").unwrap()),
                TerminationAction::Terminate,
            ),
        ]);

        assert_eq!(
            policy
                .resolve(&host("vault.corp.example.com"))
                .unwrap()
                .name(),
            "exempt"
        );
        assert_eq!(
            policy
                .resolve(&host("app.corp.example.com"))
                .unwrap()
                .name(),
            "corp"
        );
    }

    #[test]
    fn empty_policy_passes_through() {
        assert!(
            TerminationPolicy::empty()
                .resolve(&host("example.com"))
                .is_none()
        );
    }

    #[test]
    fn certificates_decide_tls_support() {
        let policy = TerminationPolicy::new([TerminationHost::new(
            "clear",
            HostMatcher::Host(host("plain.example.com")),
            TerminationAction::Terminate,
        )]);
        let clear = policy.resolve(&host("plain.example.com")).unwrap();
        assert!(clear.allows(ApplicationProtocol::Http));
        assert!(!clear.allows(ApplicationProtocol::Https));
    }
}
