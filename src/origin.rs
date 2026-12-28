// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:BFF
// SPDX-License-Identifier: Apache-2.0

//! Origin gate for cookie-authenticated requests (DESIGN.md §5).
//!
//! A BFF host `bff.{app_host}` serves one app origin: `https://{app_host}`.
//! Credentialed CORS allows that origin only, and a cookie-carrying request
//! with a foreign `Origin` is refused - a browser cannot make a hostile page
//! attach the session cookie (`SameSite=Lax`) or read the response.
//! Bearer-authenticated native clients are not ambient and are unaffected.
//!
//! The origin is derived from the authoritative `X-Sentin8-Hostname` header
//! the TLS layer injects (a client-supplied copy is stripped before it can be
//! trusted), so the gate needs no configuration.

use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// The app host a BFF host serves: `bff.{app_host}` → `{app_host}`.
pub fn app_host_for_hostname(hostname: &str) -> &str {
    let hostname = hostname.rsplit_once(':').map(|(h, _)| h).unwrap_or(hostname);
    hostname.strip_prefix("bff.").unwrap_or(hostname)
}

/// The single origin allowed for a BFF host, derived from the request's
/// authoritative `X-Sentin8-Hostname` when present, else the `Host` header
/// (the CORS layer runs outside the TLS context middleware, so the injected
/// header is not there yet). `None` when the hostname is absent or is not a
/// `bff.` host.
pub fn allowed_origin_for_request(headers: &HeaderMap) -> Option<String> {
    let hostname = headers
        .get(sentin8::middleware::context::HEADER_HOSTNAME)
        .or_else(|| headers.get(axum::http::header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let hostname = hostname.rsplit_once(':').map(|(h, _)| h).unwrap_or(hostname);
    if hostname.starts_with("bff.") {
        return Some(format!("https://{}", app_host_for_hostname(hostname)));
    }
    // Platform Dash BFF: `bff.dash.ops.sys.{tld}` → its app host is
    // `dash.ops.sys.{tld}` - same rule, no special case.
    None
}

/// True when a request carries an ambient (cookie) credential and no bearer.
pub fn has_ambient_credential(headers: &HeaderMap) -> bool {
    if crate::session::bearer_session_token(headers).is_some() {
        return false;
    }
    headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|c| {
            c.split(';').any(|part| {
                let name = part.split('=').next().unwrap_or("").trim();
                name == crate::session::SESSION_COOKIE
                    || name == "bff-pkce"
                    || name == crate::session::SENTIN8_AUTH_SESSION_COOKIE
            })
        })
        .unwrap_or(false)
}

/// Why a credentialed request was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum OriginVerdict {
    /// Allowed: no ambient credential, or same-origin, or a safe GET
    /// navigation (browsers send no `Origin` on top-level GETs).
    Allow,
    /// Cookie-authenticated request with a foreign `Origin`.
    Refuse(&'static str),
}

/// Decide a single request (pure; the middleware below wraps it).
pub fn check(
    headers: &HeaderMap,
    method: &Method,
    allowed_origin: Option<&str>,
) -> OriginVerdict {
    let origin = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if !has_ambient_credential(headers) {
        // No cookie: a bearer client or an unauthenticated call - no ambient
        // credential for a hostile page to ride.
        return OriginVerdict::Allow;
    }
    match (origin, allowed_origin) {
        (Some(o), Some(a)) if o == a => OriginVerdict::Allow,
        (Some(_), _) => OriginVerdict::Refuse("origin not allowed"),
        // Cookies + state-changing method + no Origin: a browser cannot
        // forge this legitimately (same-origin POST and cross-origin fetch
        // both carry Origin); refuse.
        (None, _) if method != Method::GET => OriginVerdict::Refuse("origin required"),
        // Safe top-level GET navigation (e.g. /auth/login): no Origin,
        // cannot be read cross-origin.
        (None, _) => OriginVerdict::Allow,
    }
}

/// Axum middleware: refuse cookie-authenticated requests whose Origin is not
/// the host's own app origin (DESIGN.md §5). Runs after the TLS context
/// middleware has injected the authoritative hostname.
pub async fn origin_gate(req: Request<axum::body::Body>, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if path == "/v1/health" || path == "/readiness" || path == "/metrics" {
        return next.run(req).await;
    }
    let allowed = allowed_origin_for_request(req.headers());
    match check(req.headers(), req.method(), allowed.as_deref()) {
        OriginVerdict::Allow => next.run(req).await,
        OriginVerdict::Refuse(reason) => {
            tracing::warn!(path = %path, reason, "bff: origin gate refused credentialed request");
            (StatusCode::FORBIDDEN, reason).into_response()
        }
    }
}

/// CORS allow-origin predicate: only the request's own derived app origin.
pub fn cors_origin_allowed(origin: &HeaderValue, parts: &axum::http::request::Parts) -> bool {
    match allowed_origin_for_request(&parts.headers) {
        Some(allowed) => origin.to_str().ok() == Some(allowed.as_str()),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdrs(hostname: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            sentin8::middleware::context::HEADER_HOSTNAME,
            hostname.parse().unwrap(),
        );
        h
    }

    #[test]
    fn app_host_is_derived_by_stripping_the_bff_label() {
        assert_eq!(
            app_host_for_hostname("bff.www.bank8.example.local.sentin8.dev"),
            "www.bank8.example.local.sentin8.dev"
        );
        assert_eq!(
            app_host_for_hostname("bff.dash.ops.sys.local.sentin8.dev"),
            "dash.ops.sys.local.sentin8.dev"
        );
    }

    #[test]
    fn allowed_origin_is_the_app_origin() {
        let h = hdrs("bff.www.bank8.example.local.sentin8.dev");
        assert_eq!(
            allowed_origin_for_request(&h).as_deref(),
            Some("https://www.bank8.example.local.sentin8.dev")
        );
        assert_eq!(allowed_origin_for_request(&hdrs("auth.ops.sys.x")), None);
    }

    #[test]
    fn allowed_origin_falls_back_to_the_host_header_for_cors() {
        let mut h = HeaderMap::new();
        h.insert(
            axum::http::header::HOST,
            "bff.www.bank8.example.local.sentin8.dev".parse().unwrap(),
        );
        assert_eq!(
            allowed_origin_for_request(&h).as_deref(),
            Some("https://www.bank8.example.local.sentin8.dev")
        );
    }

    #[test]
    fn same_origin_cookie_request_is_allowed() {
        let mut req = HeaderMap::new();
        req.insert(
            axum::http::header::ORIGIN,
            "https://www.bank8.example.local.sentin8.dev".parse().unwrap(),
        );
        req.insert(axum::http::header::COOKIE, "bff-session=s1".parse().unwrap());
        let allowed = "https://www.bank8.example.local.sentin8.dev";
        assert_eq!(check(&req, &Method::POST, Some(allowed)), OriginVerdict::Allow);
    }

    #[test]
    fn foreign_origin_is_refused() {
        let mut req = HeaderMap::new();
        req.insert(axum::http::header::ORIGIN, "https://evil.example".parse().unwrap());
        req.insert(axum::http::header::COOKIE, "bff-session=s1".parse().unwrap());
        let allowed = "https://www.bank8.example.local.sentin8.dev";
        assert_eq!(
            check(&req, &Method::POST, Some(allowed)),
            OriginVerdict::Refuse("origin not allowed")
        );
        assert_eq!(
            check(&req, &Method::GET, Some(allowed)),
            OriginVerdict::Refuse("origin not allowed")
        );
    }

    #[test]
    fn cookie_mutation_without_origin_is_refused() {
        let mut req = HeaderMap::new();
        req.insert(axum::http::header::COOKIE, "bff-session=s1".parse().unwrap());
        let allowed = "https://www.bank8.example.local.sentin8.dev";
        assert_eq!(
            check(&req, &Method::POST, Some(allowed)),
            OriginVerdict::Refuse("origin required")
        );
        // Safe navigation without Origin stays allowed.
        assert_eq!(check(&req, &Method::GET, Some(allowed)), OriginVerdict::Allow);
    }

    #[test]
    fn bearer_requests_are_not_ambient() {
        let mut req = HeaderMap::new();
        req.insert(axum::http::header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        req.insert(axum::http::header::ORIGIN, "https://evil.example".parse().unwrap());
        let allowed = "https://www.bank8.example.local.sentin8.dev";
        assert_eq!(check(&req, &Method::POST, Some(allowed)), OriginVerdict::Allow);
    }
}
