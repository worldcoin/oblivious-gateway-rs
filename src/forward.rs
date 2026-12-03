//! Outbound forwarding to the Target Resource: allowlisting, scheme/host
//! rewrites, and the HTTP client used to reach the target.
//!
//! Redirects are off by default: a target's 3xx is returned to the client
//! as-is. With `forwarding.follow_redirects`, only hops to allowlisted
//! hosts or rewrite destinations are followed — see GLOSSARY.md's "Where we
//! differ from the Go reference" section.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::uri::{Authority, PathAndQuery};
use reqwest::{Client, Url};

use crate::bhttp::BinaryHttpRequest;
use crate::config::{ForwardingConfig, RewriteTarget};
use crate::error::PayloadError;

/// Bounded upper limits on an outbound request, so one slow or unresponsive
/// target cannot hold a connection (and its in-flight request) open
/// indefinitely. The Go reference and reqwest's own defaults have no such
/// bound; this is a deliberate departure from "use library defaults" for
/// this one setting, per the organization's mandatory bounded-remote-call
/// timeout rule. Not currently operator-configurable; only the hardcoded
/// default changes.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_TARGET_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Same bound as reqwest's default redirect policy.
const MAX_REDIRECTS: usize = 10;

/// A flood of forbidden requests must not become a flood of log lines.
const FORBIDDEN_LOG_LIMIT: u32 = 10;
const FORBIDDEN_LOG_WINDOW: Duration = Duration::from_secs(1);
/// DNS names are at most 253 characters; leave room for `:port`.
const MAX_LOGGED_AUTHORITY_CHARS: usize = 260;

/// Client-supplied authority reduced to host-name characters, so it can't
/// smuggle arbitrary text (or long payloads) into logs.
fn loggable_authority(authority: &str) -> String {
    authority
        .chars()
        .take(MAX_LOGGED_AUTHORITY_CHARS)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Fixed-window limiter for forbidden-target warnings.
struct ForbiddenLogLimiter {
    state: Mutex<ForbiddenLogState>,
}

struct ForbiddenLogState {
    window_start: Instant,
    logged: u32,
    suppressed: u64,
}

impl ForbiddenLogLimiter {
    fn new() -> Self {
        Self {
            state: Mutex::new(ForbiddenLogState {
                window_start: Instant::now(),
                logged: 0,
                suppressed: 0,
            }),
        }
    }

    /// `Some(n)` if this event may be logged, where `n` is how many were
    /// dropped since the last logged one; `None` if it must be dropped.
    fn admit(&self) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if now.duration_since(state.window_start) >= FORBIDDEN_LOG_WINDOW {
            state.window_start = now;
            state.logged = 0;
        }
        if state.logged < FORBIDDEN_LOG_LIMIT {
            state.logged += 1;
            Some(std::mem::take(&mut state.suppressed))
        } else {
            state.suppressed += 1;
            None
        }
    }
}

fn target_url(scheme: &str, authority: &str, path: &str) -> Result<Url, PayloadError> {
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(PayloadError::Malformed);
    }
    authority
        .parse::<Authority>()
        .map_err(|_| PayloadError::Malformed)?;
    if authority.contains(['@', '\\']) || !path.starts_with('/') || path.contains('#') {
        return Err(PayloadError::Malformed);
    }
    let path_and_query = path
        .parse::<PathAndQuery>()
        .map_err(|_| PayloadError::Malformed)?;
    let mut url =
        Url::parse(&format!("{scheme}://{authority}/")).map_err(|_| PayloadError::Malformed)?;

    // Set components separately: joining or concatenating an untrusted path
    // can reinterpret it as credentials or a different destination.
    url.set_path(path_and_query.path());
    url.set_query(path_and_query.query());
    Ok(url)
}

/// `host[:port]` of a redirect hop, in the same form as allowlist entries.
fn hop_authority(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

/// Redirects are off unless `forwarding.follow_redirects` is set. When on,
/// each hop must be an allowlisted host or a configured rewrite
/// destination; any other hop stops and its 3xx goes back to the client.
fn redirect_policy(
    config: &ForwardingConfig,
    allowed_targets: Option<&HashSet<String>>,
) -> reqwest::redirect::Policy {
    if !config.follow_redirects {
        return reqwest::redirect::Policy::none();
    }
    // `None` only with `--allow-any-target`.
    let allowed_hops: Option<HashSet<String>> = allowed_targets.map(|allowed| {
        allowed
            .iter()
            .cloned()
            .chain(config.rewrites.values().map(|rewrite| rewrite.host.clone()))
            .collect()
    });
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let allowed = match &allowed_hops {
            None => true,
            Some(hops) => hop_authority(attempt.url()).is_some_and(|hop| hops.contains(&hop)),
        };
        if allowed {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// Forwards decapsulated binary HTTP requests to their allowlisted target.
pub struct Forwarder {
    client: Client,
    allowed_targets: Option<HashSet<String>>,
    rewrites: HashMap<String, RewriteTarget>,
    /// Set when `forwarding.log_forbidden_targets` is enabled.
    forbidden_log: Option<ForbiddenLogLimiter>,
}

impl Forwarder {
    /// Build a `Forwarder` from `[forwarding]` config. `allow_any_target`
    /// (from `--allow-any-target`) disables the allowlist entirely,
    /// regardless of `config.allowed_targets`.
    ///
    /// # Panics
    ///
    /// Never in practice: the only fallible step is building a `reqwest`
    /// client with a fixed, always-valid configuration.
    #[must_use]
    pub fn new(config: &ForwardingConfig, allow_any_target: bool) -> Self {
        let allowed_targets: Option<HashSet<String>> = if allow_any_target {
            None
        } else {
            Some(config.allowed_targets.iter().cloned().collect())
        };

        // Outbound HTTPS uses reqwest's normal certificate validation.
        let client = Client::builder()
            .redirect(redirect_policy(config, allowed_targets.as_ref()))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .expect("reqwest client with default configuration cannot fail to build");

        Self {
            client,
            allowed_targets,
            rewrites: config.rewrites.clone(),
            forbidden_log: config.log_forbidden_targets.then(ForbiddenLogLimiter::new),
        }
    }

    fn log_forbidden(&self, authority: &str) {
        let Some(limiter) = &self.forbidden_log else {
            return;
        };
        if let Some(suppressed) = limiter.admit() {
            tracing::warn!(
                requested_host = loggable_authority(authority),
                suppressed,
                "target forbidden by allowlist"
            );
        }
    }

    /// The configured `allowed_targets` entry matching `authority`, if any.
    /// Safe to log: it is operator configuration, not client-supplied
    /// text. Always `None` with `--allow-any-target`.
    pub fn allowed_target(&self, authority: &str) -> Option<&str> {
        self.allowed_targets
            .as_ref()?
            .get(authority)
            .map(String::as_str)
    }

    async fn send(&self, request: &BinaryHttpRequest) -> Result<reqwest::Response, PayloadError> {
        if let Some(allowed) = &self.allowed_targets
            && !allowed.contains(&request.authority)
        {
            self.log_forbidden(&request.authority);
            return Err(PayloadError::Forbidden);
        }

        let (scheme, host) = match self.rewrites.get(&request.authority) {
            Some(rewrite) => (rewrite.scheme.clone(), rewrite.host.clone()),
            None => (
                if request.scheme.is_empty() {
                    "https".to_string()
                } else {
                    request.scheme.clone()
                },
                request.authority.clone(),
            ),
        };

        let url = target_url(&scheme, &host, &request.path)?;

        let outbound_request = self
            .client
            .request(request.method.clone(), url)
            .headers(request.headers.clone())
            .body(request.body.clone());

        outbound_request.send().await.map_err(|err| {
            tracing::warn!(
                timed_out = err.is_timeout(),
                is_connect = err.is_connect(),
                is_request = err.is_request(),
                "target request failed"
            );
            if err.is_timeout() {
                PayloadError::TargetTimedOut
            } else {
                PayloadError::TargetFailed
            }
        })
    }

    /// Forward the binary HTTP request to its target, returning the
    /// upstream status, headers and body on success.
    ///
    /// # Errors
    ///
    /// Returns [`PayloadError::Forbidden`] if the target isn't allowlisted,
    /// [`PayloadError::Malformed`] if its target components are invalid,
    /// [`PayloadError::TargetTimedOut`] if the target didn't respond in
    /// time, or [`PayloadError::TargetFailed`] if the request couldn't be
    /// sent or its response couldn't be read.
    pub async fn forward(
        &self,
        request: &BinaryHttpRequest,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>), PayloadError> {
        let mut response = self.send(request).await?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        if response
            .content_length()
            .is_some_and(|length| length > MAX_TARGET_RESPONSE_BYTES as u64)
        {
            tracing::warn!("target response body exceeds limit");
            return Err(PayloadError::TargetFailed);
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            tracing::warn!(
                timed_out = err.is_timeout(),
                is_body = err.is_body(),
                is_decode = err.is_decode(),
                "reading target response body failed"
            );
            if err.is_timeout() {
                PayloadError::TargetTimedOut
            } else {
                PayloadError::TargetFailed
            }
        })? {
            if chunk.len() > MAX_TARGET_RESPONSE_BYTES.saturating_sub(body.len()) {
                tracing::warn!("target response body exceeds limit");
                return Err(PayloadError::TargetFailed);
            }
            body.extend_from_slice(&chunk);
        }
        Ok((status, headers, body))
    }
}

#[cfg(test)]
mod tests {
    use super::{Forwarder, MAX_TARGET_RESPONSE_BYTES, target_url};
    use crate::bhttp::BinaryHttpRequest;
    use crate::config::ForwardingConfig;
    use crate::error::PayloadError;

    #[test]
    fn paths_cannot_change_the_destination() {
        for path in [
            "/ordinary",
            "//other.example/private",
            "/\\other.example/private",
            "/@other.example/private",
            "/%2f%2fother.example/private?next=http://other.example/",
        ] {
            let url = target_url("https", "allowed.example:8443", path).unwrap();
            assert_eq!(url.host_str(), Some("allowed.example"), "{path}");
            assert_eq!(url.port(), Some(8443), "{path}");
            assert!(url.username().is_empty());
        }
    }

    #[test]
    fn invalid_target_components_are_rejected() {
        for (scheme, authority, path) in [
            ("http", "allowed.example", "@127.0.0.1:8080/private"),
            ("http", "allowed.example", "http://other.example/private"),
            ("http", "allowed.example", "relative"),
            ("http", "allowed.example", "/path#fragment"),
            ("http", "allowed.example", "/path\r\nheader"),
            ("http", "user@other.example", "/"),
            ("http", "allowed.example/path", "/"),
            ("http", "allowed.example\\other.example", "/"),
            ("file", "allowed.example", "/"),
        ] {
            assert!(target_url(scheme, authority, path).is_err());
        }
    }

    #[test]
    fn target_preserves_encoded_path_query_and_ipv6_port() {
        let url = target_url("http", "[::1]:8080", "/a%2Fb?value=%2F&next=@host").unwrap();
        assert_eq!(url.as_str(), "http://[::1]:8080/a%2Fb?value=%2F&next=@host");
    }

    #[tokio::test]
    async fn rejects_target_response_larger_than_limit() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let target = tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            connection
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        MAX_TARGET_RESPONSE_BYTES + 1
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let forwarder = Forwarder::new(
            &ForwardingConfig {
                allowed_targets: vec![authority.clone()],
                ..Default::default()
            },
            false,
        );
        let request = BinaryHttpRequest {
            method: reqwest::Method::GET,
            scheme: "http".to_string(),
            authority,
            path: "/".to_string(),
            headers: Default::default(),
            body: Vec::new(),
        };

        assert!(matches!(
            forwarder.forward(&request).await,
            Err(PayloadError::TargetFailed)
        ));
        target.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn silent_target_is_reported_as_gateway_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        // Accept the connection and hold it open without ever responding.
        let target = tokio::spawn(async move {
            let (connection, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(connection);
        });
        let forwarder = Forwarder::new(
            &ForwardingConfig {
                allowed_targets: vec![authority.clone()],
                ..Default::default()
            },
            false,
        );
        let request = BinaryHttpRequest {
            method: reqwest::Method::GET,
            scheme: "http".to_string(),
            authority,
            path: "/".to_string(),
            headers: Default::default(),
            body: Vec::new(),
        };

        let err = forwarder.forward(&request).await.unwrap_err();
        assert!(matches!(err, PayloadError::TargetTimedOut), "{err:?}");
        assert_eq!(err.status(), 504);
        target.abort();
    }
}
