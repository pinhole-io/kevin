//! Self-contained zero-npm HTML5 `<canvas>` RFB 3.8 viewer for `/view/{session_id}`.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

mod viewer_js;

use viewer_js::VIEWER_JS;

/// Strict Content-Security-Policy for `/view/{session_id}` (external `/view-assets/viewer.js`,
/// no `'unsafe-inline'` scripts, localhost WebSocket egress only).
pub const VIEW_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:*; img-src data: blob:";

/// Renders the `/view/{session_id}` HTML shell with security headers.
#[must_use]
pub fn render_viewer_html_response(session_id: &str, interactive: bool) -> Response {
    let safe_sid = escape_html_attr(session_id);
    let mode_label = if interactive {
        "Interactive Takeover"
    } else {
        "View-Only"
    };
    let badge_class = if interactive {
        "badge interactive"
    } else {
        "badge view-only"
    };
    let interactive_attr = if interactive { "true" } else { "false" };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>Kevin Live View — {safe_sid}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html, body {{
      width: 100%;
      height: 100%;
      background: #0b0d12;
      color: #e5e7eb;
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
      overflow: hidden;
      display: flex;
      flex-direction: column;
    }}
    header {{
      height: 40px;
      padding: 0 14px;
      background: #141821;
      border-bottom: 1px solid #262c3a;
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 13px;
      user-select: none;
    }}
    .left, .right {{ display: flex; align-items: center; gap: 10px; }}
    .badge {{
      padding: 2px 8px;
      border-radius: 999px;
      font-weight: 600;
      font-size: 11px;
      letter-spacing: 0.02em;
    }}
    .badge.view-only {{ background: #1e293b; color: #93c5fd; border: 1px solid #334155; }}
    .badge.interactive {{ background: #3b1d1d; color: #fca5a5; border: 1px solid #7f1d1d; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #9ca3af; font-size: 12px; }}
    #stage {{
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: hidden;
      padding: 8px;
    }}
    #screen {{
      max-width: 100%;
      max-height: 100%;
      object-fit: contain;
      background: #000;
      box-shadow: 0 8px 30px rgba(0, 0, 0, 0.6);
      outline: none;
    }}
  </style>
</head>
<body data-session-id="{safe_sid}" data-interactive="{interactive_attr}">
  <header>
    <div class="left">
      <span class="{badge_class}" id="mode-badge">{mode_label}</span>
      <span class="mono">{safe_sid}</span>
    </div>
    <div class="right">
      <span class="mono" id="geometry">--</span>
      <span class="mono" id="status">Connecting…</span>
    </div>
  </header>
  <main id="stage">
    <canvas id="screen" width="1280" height="800" tabindex="0"></canvas>
  </main>
  <script src="/view-assets/viewer.js"></script>
</body>
</html>
"#
    );

    with_security_headers(StatusCode::OK, "text/html; charset=utf-8", html)
}

/// Serves `/view-assets/viewer.js` implementing a self-contained RFC 6143 3.8 Canvas client.
#[must_use]
pub fn render_viewer_js_response() -> Response {
    with_security_headers(
        StatusCode::OK,
        "application/javascript; charset=utf-8",
        VIEWER_JS.to_owned(),
    )
}

/// Builds an HTTP error response carrying the same no-referrer / no-store headers.
#[must_use]
pub fn viewer_error_response(status: StatusCode, msg: &'static str) -> Response {
    with_security_headers(status, "text/plain; charset=utf-8", msg.to_owned())
}

fn with_security_headers(status: StatusCode, content_type: &'static str, body: String) -> Response {
    let mut resp = (status, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(VIEW_CSP),
    );
    resp
}

fn escape_html_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
