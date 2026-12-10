//! The page a person types a secure input into, and the checks every request to it must pass.

use std::net::SocketAddr;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

const STYLE: &str = "body{font:16px system-ui,sans-serif;max-width:44rem;margin:3rem auto;padding:0 1rem;\
color:#1c1c1e;background:#f5f5f7}h1{font-size:1.4rem}img{width:100%;border:1px solid #c7c7cc;\
border-radius:8px}input[type=password],input[type=text]{font:inherit;width:100%;box-sizing:border-box;\
padding:.6rem;border:1px solid #8e8e93;border-radius:8px}button{font:inherit;padding:.6rem 1.2rem;\
border-radius:8px;border:1px solid #8e8e93;background:#fff}button.go{background:#0a64d8;color:#fff;\
border-color:#0a64d8}.why{color:#b3261e}.small{color:#636366;font-size:.9rem}label{display:block;\
margin:1rem 0 .4rem}.code{font-size:2.4rem;letter-spacing:.2rem;font-weight:600}";

/// Only requests that name this server by its loopback address are answered: a page elsewhere
/// that points a name at 127.0.0.1 gets nothing. Every answer is kept out of caches and frames.
pub async fn only_this_computer(
    State(address): State<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let port = address.port();
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|host| host.to_str().ok());
    if !host.is_some_and(|host| {
        host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
    }) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let policy = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self'; \
                  frame-ancestors 'none'; base-uri 'none'";
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(policy),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

/// Whether a form came from this server's own page. A browser names the page that sent a form;
/// a program that names none has the link already and gains nothing by it.
pub fn from_this_page(headers: &HeaderMap) -> bool {
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or("");
    match headers
        .get(header::ORIGIN)
        .and_then(|origin| origin.to_str().ok())
    {
        Some(origin) => origin.strip_prefix("http://") == Some(host),
        None => true,
    }
}

pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn document(body: &str) -> String {
    titled("Type it yourself", "", body)
}

/// A whole page. `head` is put in as it is, so it must be this program's own text.
pub fn titled(title: &str, head: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">{head}\
         <title>{}</title><style>{STYLE}</style></head><body>{body}</body></html>",
        escape(title)
    )
}

pub fn note(text: &str) -> String {
    document(&format!("<h1>{}</h1>", escape(text)))
}

pub fn form(target: &str, label: &str, secret: bool, enter: bool, why: Option<&str>) -> String {
    let kind = if secret { "password" } else { "text" };
    let checked = if enter { " checked" } else { "" };
    let why = why
        .map(|why| format!("<p class=\"why\">{}</p>", escape(why)))
        .unwrap_or_default();
    document(&format!(
        "<h1>Type it yourself</h1>\
         <p>An AI agent working in <b>{target}</b> needs this filled in: <b>{label}</b></p>\
         <p class=\"small\">What you type goes to that machine as key presses, into the field that has \
         focus. The agent is not shown it. Go on only if the screen below shows the field you expect.</p>\
         <img src=\"screen.jpg\" alt=\"The machine's screen now\">{why}\
         <form method=\"post\" autocomplete=\"off\">\
         <label for=\"value\">{label}</label>\
         <input id=\"value\" name=\"value\" type=\"{kind}\" autofocus autocomplete=\"off\" \
         autocapitalize=\"off\" spellcheck=\"false\">\
         <label><input type=\"checkbox\" name=\"enter\"{checked}> Press Enter afterwards</label>\
         <p><button class=\"go\" type=\"submit\">Type it into {target}</button> \
         <button type=\"submit\" name=\"cancel\" value=\"1\" formnovalidate>Cancel</button></p></form>",
        target = escape(target),
        label = escape(label),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_agent_wrote_cannot_become_markup() {
        let page = form(
            "vm<1>",
            "<script>alert(1)</script>\" onfocus='x'",
            true,
            false,
            None,
        );
        assert!(!page.contains("<script>"));
        assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot; onfocus=&#39;x&#39;"));
        assert!(page.contains("type=\"password\""));
        assert!(form("vm", "email", false, true, None).contains("type=\"text\""));
    }

    #[test]
    fn a_form_from_another_site_is_refused() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:4000"));
        assert!(
            from_this_page(&headers),
            "no origin: not a browser's cross-site form"
        );
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:4000"),
        );
        assert!(from_this_page(&headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://example.com"),
        );
        assert!(!from_this_page(&headers));
    }
}
