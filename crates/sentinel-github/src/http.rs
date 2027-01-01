use std::time::Duration;

use crate::{Error, Result};

const MAX_BODY: u64 = 64 * 1024;
/// The largest request body a caller that does not state its own may send.
const MAX_REQUEST: usize = 64 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Client {
    agent: ureq::Agent,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn post_authenticated(
        &self,
        url: &str,
        token: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let body = serde_json::to_vec(body).map_err(|_| Error::Config("request body"))?;
        if body.len() > MAX_BODY as usize {
            return Err(Error::Config("request size"));
        }
        let authorization = bearer(token)?;
        let response = self
            .agent
            .post(url)
            .header("accept", "application/vnd.github+json")
            .header("content-type", "application/json")
            .header("x-github-api-version", "2022-11-28")
            .header("authorization", authorization)
            .send(body.as_slice())
            .map_err(transport)?;
        json(response)
    }
    pub fn new() -> Client {
        let config = ureq::Agent::config_builder()
            .tls_config(sentinel_core::trust::machine())
            .timeout_global(Some(TIMEOUT))
            .max_redirects(0)
            .max_response_header_size(MAX_HEADERS)
            // GitHub reports OAuth failures as 200 with a body; statuses are data, not errors.
            .http_status_as_error(false)
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")))
            .build();
        Client {
            agent: ureq::Agent::new_with_config(config),
        }
    }

    /// The secret travels in the body, not in a URL that a log could record.
    pub fn post_form(&self, url: &str, fields: &[(&str, &str)]) -> Result<serde_json::Value> {
        let response = self
            .agent
            .post(url)
            .header("accept", "application/json")
            .send_form(fields.iter().copied())
            .map_err(transport)?;
        json(response)
    }

    pub fn get_authenticated(&self, url: &str, token: &str) -> Result<serde_json::Value> {
        let authorization = bearer(token)?;
        let response = self
            .agent
            .get(url)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header("authorization", authorization)
            .call()
            .map_err(transport)?;
        json(response)
    }

    pub fn get_anonymous(&self, url: &str) -> Result<serde_json::Value> {
        let response = self
            .agent
            .get(url)
            .header("accept", "application/json")
            .call()
            .map_err(transport)?;
        json(response)
    }

    /// An unauthenticated empty `POST` whose answer may carry credentials: the response text is
    /// wiped once parsed, and the caller moves the secrets out of the returned value.
    pub fn post_anonymous(&self, url: &str) -> Result<Reply> {
        let mut response = self
            .agent
            .post(url)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .send_empty()
            .map_err(transport)?;
        let status = response.status().as_u16();
        let mut text = response
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(transport)?;
        let body = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
        sentinel_auth::secret::wipe_string(&mut text);
        Ok(Reply {
            status,
            retry_after_s: None,
            rate_limit_reset_s: None,
            next_cursor: None,
            body,
        })
    }

    pub fn send_json(
        &self,
        method: &str,
        url: &str,
        token: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Reply> {
        self.send_json_bounded(method, url, token, body, MAX_BODY)
    }

    pub fn send_json_bounded(
        &self,
        method: &str,
        url: &str,
        token: &str,
        body: Option<&serde_json::Value>,
        max_body: u64,
    ) -> Result<Reply> {
        self.send_json_at_most(method, url, token, body, MAX_REQUEST, max_body)
    }

    /// The same call with the request's own bound stated by the caller: a tree carries the files it
    /// changes, so one request is larger than a status update.
    pub fn send_json_at_most(
        &self,
        method: &str,
        url: &str,
        token: &str,
        body: Option<&serde_json::Value>,
        max_request: usize,
        max_body: u64,
    ) -> Result<Reply> {
        let encoded = match body {
            Some(value) => {
                Some(serde_json::to_vec(value).map_err(|_| Error::Config("request body"))?)
            }
            None => None,
        };
        if encoded.as_ref().is_some_and(|b| b.len() > max_request) {
            return Err(Error::Config("request size"));
        }
        if !matches!(method, "GET" | "POST" | "PATCH" | "DELETE") {
            return Err(Error::Config("request method"));
        }
        let authorization = bearer(token)?;
        let request = ureq::http::Request::builder()
            .method(method)
            .uri(url)
            .header("accept", "application/vnd.github+json")
            .header("content-type", "application/json")
            .header("x-github-api-version", "2022-11-28")
            .header("authorization", authorization)
            .body(encoded.unwrap_or_default())
            .map_err(|_| Error::Config("request"))?;
        let response = self.agent.run(request).map_err(transport)?;
        reply(response, max_body)
    }
}

/// The `authorization` header value, `Bearer <token>`, built into one exactly sized buffer that is
/// overwritten with zeros when this guard drops, so the token's text never outlives the request build in a
/// freed heap region the way a `format!` string would.
///
/// Not wiped, and out of this crate's reach: the `HeaderValue` the request owns (a copy the `http` crate
/// makes and frees without clearing), the serialized request `ureq` keeps in its connection's reused output
/// buffer, and the TLS record buffers. The value is marked sensitive so `Debug` output of a request never
/// prints it, and nothing here logs it. See docs/github-app.md.
struct BearerBuffer(Vec<u8>);

impl BearerBuffer {
    const SCHEME: &'static [u8] = b"Bearer ";

    fn new(token: &str) -> Self {
        let mut value = Vec::with_capacity(Self::SCHEME.len() + token.len());
        value.extend_from_slice(Self::SCHEME);
        value.extend_from_slice(token.as_bytes());
        Self(value)
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn wipe(&mut self) {
        sentinel_auth::secret::wipe(&mut self.0);
    }
}

impl Drop for BearerBuffer {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The header value for `token`; the buffer it was copied from is wiped before this returns. A token that
/// is not a valid header value is refused without being echoed.
fn bearer(token: &str) -> Result<ureq::http::HeaderValue> {
    let buffer = BearerBuffer::new(token);
    let mut value = ureq::http::HeaderValue::from_bytes(buffer.as_bytes())
        .map_err(|_| Error::Config("authorization"))?;
    value.set_sensitive(true);
    Ok(value)
}

pub struct Reply {
    pub status: u16,
    pub retry_after_s: Option<i64>,
    pub rate_limit_reset_s: Option<i64>,
    /// Where the next page starts, of a list that is paged by a cursor.
    pub next_cursor: Option<String>,
    pub body: serde_json::Value,
}

impl Reply {
    /// The error for a status the caller has no use for.
    pub(crate) fn failure(&self) -> Error {
        match self.rate_limit() {
            Some(retry_after_ms) => Error::RateLimited { retry_after_ms },
            None => Error::Transport(format!("status {}", self.status)),
        }
    }

    /// Whether this answer is a rate limit, and the pause it asks for when it names one. GitHub also sends a
    /// secondary limit as a `403` without any timing header, which only its message tells from a missing permission.
    pub(crate) fn rate_limit(&self) -> Option<Option<i64>> {
        if !matches!(self.status, 403 | 429) {
            return None;
        }
        let pause = self
            .retry_after_s
            .map(|s| s.clamp(1, 3600) * 1000)
            .or_else(|| {
                self.rate_limit_reset_s.map(|epoch| {
                    epoch
                        .saturating_mul(1000)
                        .saturating_sub(crate::now_ms())
                        .max(0)
                })
            });
        let limited = pause.is_some()
            || self.status == 429
            || self.body["message"].as_str().is_some_and(|message| {
                let message = message.to_ascii_lowercase();
                message.contains("rate limit") || message.contains("abuse detection")
            });
        limited.then_some(pause)
    }
}

fn reply(mut response: ureq::http::Response<ureq::Body>, max_body: u64) -> Result<Reply> {
    let status = response.status().as_u16();
    let header = |name: &str| -> Option<String> {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let retry_after_s = header("retry-after").and_then(|v| v.trim().parse::<i64>().ok());
    let remaining_zero = header("x-ratelimit-remaining").as_deref() == Some("0");
    let rate_limit_reset_s = if remaining_zero {
        header("x-ratelimit-reset").and_then(|v| v.trim().parse::<i64>().ok())
    } else {
        None
    };
    let next_cursor = header("link").as_deref().and_then(next_cursor);
    let body = response
        .body_mut()
        .with_config()
        .limit(max_body)
        .read_to_string()
        .map_err(transport)?;
    let body = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
    Ok(Reply {
        status,
        retry_after_s,
        rate_limit_reset_s,
        next_cursor,
        body,
    })
}

/// The `cursor` of the `rel="next"` address in a `link` header. Only that is taken, never the address.
fn next_cursor(link: &str) -> Option<String> {
    let next = link.split(',').find(|part| part.contains("rel=\"next\""))?;
    let (address, _) = next.trim().strip_prefix('<')?.split_once('>')?;
    let (_, query) = address.split_once('?')?;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("cursor="))
        .filter(|cursor| {
            (1..=256).contains(&cursor.len())
                && cursor
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.~%".contains(&b))
        })
        .map(str::to_owned)
}

fn json(response: ureq::http::Response<ureq::Body>) -> Result<serde_json::Value> {
    let reply = reply(response, MAX_BODY)?;
    if (200..300).contains(&reply.status) {
        return match reply.body {
            serde_json::Value::Null => Err(Error::Response("body is not JSON")),
            body => Ok(body),
        };
    }
    Err(reply.failure())
}

/// Summarized by kind: ureq messages can include the URL, which may carry a credential.
fn transport(error: impl Into<TransportKind>) -> Error {
    Error::Transport(error.into().0)
}

pub struct TransportKind(String);

impl From<ureq::Error> for TransportKind {
    fn from(error: ureq::Error) -> Self {
        TransportKind(
            match error {
                ureq::Error::Timeout(_) => "timed out",
                ureq::Error::ConnectionFailed => "connection failed",
                ureq::Error::Io(e) => match e.kind() {
                    std::io::ErrorKind::ConnectionReset => "connection reset",
                    std::io::ErrorKind::UnexpectedEof => "connection closed early",
                    std::io::ErrorKind::ConnectionAborted => "connection aborted",
                    _ => "io",
                },
                ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed => "redirected",
                ureq::Error::BodyExceedsLimit(_) => "response too large",
                ureq::Error::Tls(_) => "TLS failed",
                _ => "request rejected",
            }
            .to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "ghs_0123456789abcdefghijklmnopqrstuvwxyz";

    /// The form of the header is that of "Using pagination in the REST API" in GitHub's documentation.
    #[test]
    fn the_next_page_is_taken_from_the_link_header() {
        let page = |rel: &str, cursor: &str| {
            format!(
                "<https://api.github.com/app/hook/deliveries?per_page=100&cursor={cursor}>; rel=\"{rel}\""
            )
        };
        let both = format!("{}, {}", page("prev", "v1_1"), page("next", "v1_2"));
        assert_eq!(next_cursor(&both).as_deref(), Some("v1_2"));
        assert_eq!(next_cursor(&page("prev", "v1_1")), None);
        assert_eq!(next_cursor(&page("next", "a b")), None);
    }

    #[test]
    fn a_wiped_bearer_buffer_holds_no_token_byte() {
        let mut buffer = BearerBuffer::new(TOKEN);
        assert_eq!(buffer.as_bytes(), format!("Bearer {TOKEN}").as_bytes());
        buffer.wipe();
        assert_eq!(buffer.as_bytes().len(), "Bearer ".len() + TOKEN.len());
        assert!(
            buffer.as_bytes().iter().all(|&byte| byte == 0),
            "every byte, the scheme and the token alike, is zero after the wipe"
        );
    }

    #[test]
    fn the_header_value_carries_the_token_marked_sensitive_and_never_debug_prints_it() {
        let value = bearer(TOKEN).unwrap();
        assert_eq!(value.as_bytes(), format!("Bearer {TOKEN}").as_bytes());
        assert!(value.is_sensitive());
        assert!(!format!("{value:?}").contains(TOKEN));
    }

    #[test]
    fn a_token_that_is_not_a_header_value_is_refused_without_being_echoed() {
        let token = "ghs_bad\nline";
        let error = bearer(token).unwrap_err();
        assert!(matches!(error, Error::Config("authorization")));
        assert!(!format!("{error} {error:?}").contains("ghs_bad"));
    }
}
