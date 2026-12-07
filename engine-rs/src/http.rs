// http.rs — ureq-based HTTP helpers mirroring the Go engine's client behavior.
use std::io::Read;
use std::time::Duration;

// query_escape mirrors Go's url.QueryEscape (url.Values.Encode uses it).
// ASCII alphanumerics and -_.~ stay; space becomes '+'; the rest %XX.
pub fn query_escape(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

// agent builds the shared agent: rustls + overall timeout, redirects off
// (both helpers follow redirects by hand for exact header policy parity).
fn agent(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .build()
}

const MAX_HTTP_BODY_BYTES: u64 = 32 * 1024 * 1024;

// http_get mirrors intel.go httpGet: uses the token only over https, follows
// up to 10 redirects by hand, and drops Authorization on any redirect that is
// not https-and-same-host. Responses exceeding 32 MiB fail closed instead of
// being truncated, and errors omit URLs so private subscription tokens never
// leak into logs or status files.
pub fn http_get(url: &str, token: &str) -> Result<Vec<u8>, String> {
    http_get_with_limit(url, token, MAX_HTTP_BODY_BYTES)
}

fn http_get_with_limit(url: &str, token: &str, max_body_bytes: u64) -> Result<Vec<u8>, String> {
    let a = agent(Duration::from_secs(60));
    let use_token = !token.is_empty() && url_startswith_https(url);
    let original_host = url_host(url).to_string();
    let mut current = url.to_string();
    let mut remaining_hops = 10usize;
    loop {
        let orig_hop = remaining_hops == 10;
        let is_https = url_startswith_https(&current);
        let same_host = url_host(&current).eq_ignore_ascii_case(&original_host);
        let mut req = a.get(&current).set("User-Agent", "abuseguard-intel/1.0");
        let attach_token = use_token && is_https && (orig_hop || same_host);
        if attach_token {
            req = req.set("Authorization", &format!("Bearer {}", token));
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                // 4xx/5xx: omit URL so query/path credentials stay out of logs.
                let _ = r;
                return Err(format!("HTTP {}", code));
            }
            Err(ureq::Error::Transport(t)) => {
                // ureq::Transport::to_string embeds the full URL; report kind only.
                return Err(format!("transport error ({:?})", t.kind()));
            }
        };
        let status = resp.status();
        if (300..400).contains(&status) {
            if remaining_hops == 0 {
                return Err("stopped after 10 redirects".to_string());
            }
            let loc = resp.header("Location").unwrap_or("").to_string();
            remaining_hops -= 1;
            current = resolve_location(&current, &loc)?;
            continue;
        }
        if status != 200 {
            return Err(format!("HTTP {}", status));
        }
        let mut body = Vec::new();
        resp.into_reader()
            .take(max_body_bytes.saturating_add(1))
            .read_to_end(&mut body)
            .map_err(|e| format!("read response failed ({:?})", e.kind()))?;
        if body.len() as u64 > max_body_bytes {
            return Err(if max_body_bytes == MAX_HTTP_BODY_BYTES {
                "response exceeds 32 MiB limit".to_string()
            } else {
                format!("response exceeds {} byte limit", max_body_bytes)
            });
        }
        return Ok(body);
    }
}

pub fn url_startswith_https(url: &str) -> bool {
    url.starts_with("https://")
}

pub fn url_host(url: &str) -> &str {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let end = rest.find('/').unwrap_or(rest.len());
    &rest[..end]
}

fn url_split(url: &str) -> (String, String, String) {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https".to_string(), r.to_string())
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http".to_string(), r.to_string())
    } else {
        return (String::new(), String::new(), url.to_string());
    };
    let end = rest.find('/').unwrap_or(rest.len());
    let (host, path) = rest.split_at(end);
    (scheme, host.to_string(), path.to_string())
}

// resolve_location handles absolute URLs, absolute paths, and simple relative
// paths. Deep RFC 3986 normalization is out of scope: list hosts emit
// absolute or root-relative Locations.
fn resolve_location(base: &str, loc: &str) -> Result<String, String> {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    let (scheme, host, path) = url_split(base);
    if scheme.is_empty() {
        return Err("invalid redirect location".to_string());
    }
    if loc.starts_with('/') {
        return Ok(format!("{}://{}{}", scheme, host, loc));
    }
    // relative: resolve against the base path's directory
    let dir = match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    };
    Ok(format!("{}://{}{}{}", scheme, host, dir, loc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{start_server, HttpResp};

    #[test]
    fn query_escape_matches_go() {
        assert_eq!(query_escape("192.0.2.1"), "192.0.2.1");
        assert_eq!(
            query_escape("Repeated probing: 5 requests."),
            "Repeated+probing%3A+5+requests."
        );
        assert_eq!(query_escape("18,22"), "18%2C22");
    }

    #[test]
    fn http_get_follows_absolute_redirect_and_returns_body() {
        let target = start_server(|_| HttpResp::body("ok"));
        let target_url = target.url.clone();
        let redirect = start_server(move |r| {
            assert!(r.header("Authorization").is_empty()); // http: token never attached
            HttpResp::redirect(&target_url)
        });
        let body = http_get(&redirect.url, "secret-token").unwrap();
        assert_eq!(body, b"ok");
        assert_eq!(target.count(), 1);
    }

    #[test]
    fn http_get_errors_on_http_status_without_leaking_url() {
        let srv = start_server(|_| HttpResp::status(404));
        let secret_url = format!("{}/private-path/feed.txt?token=supersecret42", srv.url);
        let err = http_get(&secret_url, "").unwrap_err();
        assert_eq!(err, "HTTP 404");
        assert!(!err.contains("private-path") && !err.contains("supersecret42"));
    }

    #[test]
    fn http_get_transport_error_does_not_leak_url() {
        let err = http_get("http://127.0.0.1:1/secret-path?api_key=tok999", "").unwrap_err();
        assert!(err.starts_with("transport error ("), "err={}", err);
        assert!(
            !err.contains("secret-path") && !err.contains("tok999") && !err.contains("127.0.0.1"),
            "err leaked url: {}",
            err
        );
    }

    #[test]
    fn http_get_rejects_oversized_response_instead_of_truncating() {
        let exact = start_server(|_| HttpResp::body("12345678"));
        assert_eq!(http_get_with_limit(&exact.url, "", 8).unwrap(), b"12345678");

        let oversized = start_server(|_| HttpResp::body("123456789"));
        let err = http_get_with_limit(&oversized.url, "", 8).unwrap_err();
        assert!(err.contains("exceeds"), "err={}", err);
    }
}
