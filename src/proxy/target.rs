use std::{fmt, net::SocketAddr};

use http::{Uri, uri::Authority};
use thiserror::Error;

use crate::{
    acl::ast::OwnedConcreteOperand,
    proxy::{
        context::OwnedRequestContext,
        host::{CanonicalHost, CanonicalHostError},
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetAuthority {
    pub host: CanonicalHost,
    pub port: u16,
    pub explicit_port: bool,
}

/// The destination currently in effect for a tunnelled request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetState {
    pub target: TargetAuthority,
}

#[derive(Debug, Error)]
pub enum RedirectError {
    #[error("The redirect target has no authority")]
    MissingAuthority,
    #[error(transparent)]
    InvalidTarget(#[from] TargetAuthorityError),
}

impl TargetState {
    pub fn new(target: TargetAuthority) -> Self {
        Self { target }
    }

    /// Apply an ACL redirect.
    ///
    /// A redirect that names no port keeps the port currently in effect, so a
    /// policy can redirect a host without silently moving the connection to the
    /// scheme default.
    pub fn apply_redirect(&mut self, redirect: &Uri) -> Result<(), RedirectError> {
        let authority = redirect
            .authority()
            .ok_or(RedirectError::MissingAuthority)?;

        self.target = TargetAuthority::parse(authority, self.target.port)?;

        Ok(())
    }
}

impl TargetState {
    /// Publish the target currently in effect into the ACL context.
    pub fn seed_acl_context(&self, ctx: &mut OwnedRequestContext) {
        let host = self.target.host.as_str().to_owned();

        ctx.acl_ctx.insert(
            "host".to_owned(),
            OwnedConcreteOperand::String(host.clone()),
        );
        ctx.acl_ctx
            .insert("tunnel.host".to_owned(), OwnedConcreteOperand::String(host));
        ctx.acl_ctx.insert(
            "port".to_owned(),
            OwnedConcreteOperand::Number(self.target.port.into()),
        );
        ctx.acl_ctx.insert(
            "tunnel.port".to_owned(),
            OwnedConcreteOperand::Number(self.target.port.into()),
        );
    }
}

#[derive(Debug, Error)]
pub enum TargetAuthorityError {
    #[error("The authority has no host")]
    MissingHost,
    #[error(transparent)]
    InvalidHost(#[from] CanonicalHostError),
}

impl TargetAuthority {
    pub fn parse(authority: &Authority, default_port: u16) -> Result<Self, TargetAuthorityError> {
        if authority.host().is_empty() {
            return Err(TargetAuthorityError::MissingHost);
        }

        Ok(Self {
            host: CanonicalHost::parse(authority.host())?,
            port: authority.port_u16().unwrap_or(default_port),
            explicit_port: authority.port_u16().is_some(),
        })
    }

    pub fn from_host_port(host: &str, port: u16) -> Result<Self, TargetAuthorityError> {
        Ok(Self {
            host: CanonicalHost::parse(host)?,
            port,
            explicit_port: true,
        })
    }

    pub fn from_target_addr(target: &crate::proxy::context::TargetAddr) -> Option<Self> {
        match target {
            crate::proxy::context::TargetAddr::Domain(host, port) => {
                Self::from_host_port(host, *port).ok()
            }
            crate::proxy::context::TargetAddr::IP(address) => Self::from_socket_addr(*address).ok(),
        }
    }

    pub fn host_and_port(&self) -> (String, u16) {
        (self.host.as_str().to_owned(), self.port)
    }

    pub fn from_socket_addr(address: SocketAddr) -> Result<Self, TargetAuthorityError> {
        let host = match address {
            SocketAddr::V4(address) => address.ip().to_string(),
            SocketAddr::V6(address) => format!("[{}]", address.ip()),
        };

        Self::from_host_port(&host, address.port())
    }
}

impl fmt::Display for TargetAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = self.host.as_str();

        if host.contains(':') && !host.starts_with('[') {
            write!(formatter, "[{host}]:{}", self.port)
        } else {
            write!(formatter, "{host}:{}", self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_with_explicit_port() {
        let authority: Authority = "example.com:8443".parse().unwrap();
        let target = TargetAuthority::parse(&authority, 443).unwrap();

        assert_eq!(target.host.as_str(), "example.com");
        assert_eq!(target.port, 8443);
        assert!(target.explicit_port);
        assert_eq!(target.to_string(), "example.com:8443");
    }

    #[test]
    fn parses_host_with_default_port() {
        let authority: Authority = "Example.COM.".parse().unwrap();
        let target = TargetAuthority::parse(&authority, 443).unwrap();

        assert_eq!(target.host.as_str(), "example.com");
        assert_eq!(target.port, 443);
        assert!(!target.explicit_port);
        assert_eq!(target.to_string(), "example.com:443");
    }

    #[test]
    fn formats_ipv6_with_brackets() {
        let target = TargetAuthority::from_socket_addr("[::1]:443".parse().unwrap()).unwrap();
        assert_eq!(target.to_string(), "[::1]:443");
    }

    fn number(ctx: &crate::proxy::context::OwnedRequestContext, name: &str) -> Option<i64> {
        match ctx.acl_ctx.fork().resolve_variable(name) {
            Some(crate::acl::ast::ConcreteOperand::Number(value)) => Some(value),
            _ => None,
        }
    }

    fn text(ctx: &crate::proxy::context::OwnedRequestContext, name: &str) -> Option<String> {
        match ctx.acl_ctx.fork().resolve_variable(name) {
            Some(crate::acl::ast::ConcreteOperand::String(value)) => Some(value.to_owned()),
            _ => None,
        }
    }

    fn state(authority: &str) -> TargetState {
        let authority: Authority = authority.parse().unwrap();
        TargetState::new(TargetAuthority::parse(&authority, 443).unwrap())
    }

    #[test]
    fn redirect_with_an_explicit_port_replaces_the_port() {
        let mut target = state("original.example.com:443");
        target
            .apply_redirect(
                &"https://redirected.example.com:8443"
                    .parse::<Uri>()
                    .unwrap(),
            )
            .unwrap();

        assert_eq!(target.target.host.as_str(), "redirected.example.com");
        assert_eq!(target.target.port, 8443);
        assert_eq!(target.target.to_string(), "redirected.example.com:8443");
    }

    #[test]
    fn redirect_without_a_port_keeps_the_port_in_effect() {
        let mut target = state("original.example.com:8443");
        target
            .apply_redirect(&"https://redirected.example.com".parse::<Uri>().unwrap())
            .unwrap();

        assert_eq!(target.target.host.as_str(), "redirected.example.com");
        assert_eq!(target.target.port, 8443);
    }

    #[test]
    fn redirect_to_an_ipv6_literal_stays_bracketed() {
        let mut target = state("original.example.com:443");
        target
            .apply_redirect(&"https://[2001:0DB8::1]:8443".parse::<Uri>().unwrap())
            .unwrap();

        assert_eq!(target.target.to_string(), "[2001:db8::1]:8443");
    }

    /// The regression this whole refactor exists for: after a redirect, the ACL
    /// context must describe the destination the tunnel will actually reach.
    /// Before the fix the re-evaluation during the direct-exit branch still saw
    /// the original host and port, so a policy keyed on the redirect target
    /// silently failed to match.
    #[test]
    fn seeding_after_a_redirect_publishes_the_redirected_target() {
        let mut ctx =
            crate::proxy::context::OwnedRequestContext::new("127.0.0.1:1234".parse().unwrap());

        let mut target = state("original.example.com:443");
        target.seed_acl_context(&mut ctx);

        assert_eq!(number(&ctx, "port"), Some(443));
        assert_eq!(text(&ctx, "host").as_deref(), Some("original.example.com"));

        target
            .apply_redirect(
                &"https://redirected.example.com:8443"
                    .parse::<Uri>()
                    .unwrap(),
            )
            .unwrap();
        target.seed_acl_context(&mut ctx);

        assert_eq!(
            number(&ctx, "port"),
            Some(8443),
            "the ACL context must expose the redirected port"
        );
        assert_eq!(
            number(&ctx, "tunnel.port"),
            Some(8443),
            "tunnel.port must track the redirect too"
        );
        assert_eq!(
            text(&ctx, "host").as_deref(),
            Some("redirected.example.com"),
            "the ACL context must expose the redirected host"
        );
        assert_eq!(
            text(&ctx, "tunnel.host").as_deref(),
            Some("redirected.example.com")
        );
    }

    #[test]
    fn redirect_without_a_host_is_rejected() {
        let mut target = state("original.example.com:443");

        assert!(matches!(
            target.apply_redirect(&"/relative/path".parse::<Uri>().unwrap()),
            Err(RedirectError::MissingAuthority)
        ));
        assert_eq!(target.target.host.as_str(), "original.example.com");
    }
}
