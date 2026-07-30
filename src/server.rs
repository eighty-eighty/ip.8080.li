use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use tower_http::cors::CorsLayer;

use crate::geo::GeoService;
use crate::{country_flag, render_text, render_xml, GeoResponse};

// ─── App State ──────────────────────────────────────────────────────────────

pub struct AppState {
    pub geo: Arc<GeoService>,
    pub powered_by: String,
    pub debug: bool,
}

// ─── Server ─────────────────────────────────────────────────────────────────

pub async fn run_server(
    host: &str,
    port: &str,
    _db_path: Option<String>,
    powered_by: String,
    debug: bool,
    geo: Arc<GeoService>,
) {
    let state = Arc::new(AppState {
        geo,
        powered_by,
        debug,
    });

    let app = Router::new()
        .route("/", any(handler))
        .route("/{*path}", any(handler))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = format!("{}:{}", host, port);
    eprintln!("🚀 Server running at http://{}", addr);

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server");
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("signal handler");

    tokio::select! {
        _ = ctrl_c => {},
        _ = term.recv() => {},
    }

    eprintln!("shutting down...");
}

// ─── Handler ────────────────────────────────────────────────────────────────

async fn handler(
    state: axum::extract::State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("");

    // Parse query params manually (avoids pulling in url/querystring deps)
    let params = parse_query(query);

    // Format detection
    let format = params
        .get("format")
        .or_else(|| params.get("fmt"))
        .cloned()
        .or_else(|| {
            if path.starts_with("/geo") {
                let ext = path.trim_start_matches("/geo");
                if !ext.is_empty() {
                    Some(ext.trim_start_matches('.').to_string())
                } else {
                    None
                }
            } else {
                None
            }
        })
        .unwrap_or_else(|| "text".to_string());

    let callback = params
        .get("callback")
        .or_else(|| params.get("cb"))
        .cloned()
        .unwrap_or_else(|| "callback".to_string());

    // Client IP detection
    let headers = req.headers();
    let client_ip = headers
        .get("CF-Connecting-IPv6")
        .or_else(|| headers.get("CF-Connecting-IP"))
        .or_else(|| headers.get("X-Forwarded-For"))
        .or_else(|| headers.get("X-Real-IP"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            req.uri()
                .host()
                .unwrap_or("127.0.0.1")
                .to_string()
        });

    let ip = params
        .get("ip")
        .cloned()
        .unwrap_or_else(|| client_ip.clone());

    let show_details = (path != "/" && path != "/ip") || params.contains_key("ip");

    if state.debug {
        eprintln!(
            "[{}] {:?} request from {}",
            chrono_now(),
            req.method(),
            client_ip
        );
    }

    // Build response
    let mut resp = GeoResponse::new(&ip);
    if show_details {
        if let Some(raw) = state.geo.lookup(&ip) {
            resp = raw;

            // Fallback to Cloudflare headers
            if resp.country_code.is_empty() {
                resp.country_code = header_str(headers, "CF-IPCountry");
            }
            if resp.continent_code.is_empty() {
                resp.continent_code = header_str(headers, "CF-IPContinent");
            }
            if resp.city.is_empty() {
                resp.city = header_str(headers, "CF-IPCity");
            }
            if resp.postal_code.is_empty() {
                resp.postal_code = header_str(headers, "CF-Postal-Code");
            }
            if resp.latitude == 0.0 {
                if let Ok(v) = header_str(headers, "CF-IPLatitude").parse::<f64>() {
                    resp.latitude = v;
                }
            }
            if resp.longitude == 0.0 {
                if let Ok(v) = header_str(headers, "CF-IPLongitude").parse::<f64>() {
                    resp.longitude = v;
                }
            }
            if resp.timezone.is_empty() {
                resp.timezone = header_str(headers, "CF-Timezone");
            }
            if resp.asn == 0 {
                if let Ok(v) = header_str(headers, "X-ASN").parse::<u64>() {
                    resp.asn = v;
                }
            }
            if resp.as_organization.is_empty() {
                resp.as_organization = header_str(headers, "CF-ASOrganization");
            }
            if resp.region_code.is_empty() && !resp.country_code.is_empty() {
                resp.region_code = header_str(headers, "CF-Region-Code");
                resp.region = header_str(headers, "CF-Region");
            }
            if resp.region_code.is_empty() {
                let ray = header_str(headers, "CF-Ray");
                if let Some(pos) = ray.find('-') {
                    resp.region_code = ray[pos + 1..].to_string();
                }
            }

            if !resp.country_code.is_empty() {
                resp.flag = country_flag(&resp.country_code);
            }
        }
    }

    let powered_by = if state.powered_by.is_empty() {
        header_str(headers, "Host")
    } else {
        state.powered_by.clone()
    };

    // Favicon
    if path.contains("/favicon.ico") {
        return Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "image/svg+xml")
            .header("Access-Control-Allow-Origin", "*")
            .header("Cache-Control", "public, max-age=60, s-maxage=300")
            .header("Connection", "keep-alive")
            .header("X-Powered-By", &powered_by)
            .header("X-Client-IP", &client_ip)
            .body(Body::from(
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text x="50" y="50" font-size="90" text-anchor="middle" dominant-baseline="central">🌐</text></svg>"#,
            ))
            .unwrap();
    }

    // Build response body based on format
    let (content_type, body) = match format.as_str() {
        "json" => ("application/json", render_json(&resp)),
        "jsonp" => ("application/javascript", render_jsonp(&resp, &callback)),
        "xml" => ("application/xml", render_xml(&resp)),
        _ => (
            "text/plain; charset=utf-8",
            render_text(&resp),
        ),
    };

    let response = Response::builder()
        .status(StatusCode::OK)
        .header("Connection", "keep-alive")
        .header("Access-Control-Allow-Origin", "*")
        .header("Cache-Control", "public, max-age=60, s-maxage=300")
        .header(
            "X-Powered-By",
            &powered_by,
        )
        .header("X-Client-IP", &client_ip)
        .header("Content-Type", content_type)
        .body(Body::from(body))
        .unwrap();
    response
}

// ─── Helpers ────────────────────────────────────────────────────────────────

fn parse_query(query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    if query.is_empty() {
        return map;
    }
    for pair in query.split('&') {
        if let Some(pos) = pair.find('=') {
            let key = url_decode(&pair[..pos]);
            let val = url_decode(&pair[pos + 1..]);
            map.insert(key, val);
        } else if !pair.is_empty() {
            map.insert(url_decode(pair), String::new());
        }
    }
    map
}

fn url_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'+' => out.push(' '),
            b'%' => {
                let hi = bytes.next().and_then(hex_val).unwrap_or(0);
                let lo = bytes.next().and_then(hex_val).unwrap_or(0);
                out.push((hi << 4 | lo) as char);
            }
            _ => out.push(b as char),
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn chrono_now() -> String {
    // RFC3339-like without pulling in chrono
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let secs = now.as_secs();
    // Simple UTC datetime
    let days = secs / 86400;
    let time_secs = secs % 86400;
    let hours = time_secs / 3600;
    let minutes = (time_secs % 3600) / 60;
    let seconds = time_secs % 60;

    // Calculate year/month/day from days since epoch
    let mut y = 1970i64;
    let mut d = days as i64;
    loop {
        let year_days = if is_leap(y) { 366 } else { 365 };
        if d < year_days {
            break;
        }
        d -= year_days;
        y += 1;
    }
    let month_days = if is_leap(y) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut m = 0;
    for (i, &md) in month_days.iter().enumerate() {
        if d < md {
            m = i + 1;
            break;
        }
        d -= md;
    }
    if m == 0 {
        m = 12;
    }

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, m, d + 1, hours, minutes, seconds
    )
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

// ─── Output Rendering ───────────────────────────────────────────────────────

pub fn render_json(resp: &GeoResponse) -> String {
    serde_json::to_string(resp).unwrap_or_default() + "\n"
}

pub fn render_jsonp(resp: &GeoResponse, callback: &str) -> String {
    let json = serde_json::to_string(resp).unwrap_or_default();
    format!("{}({});\n", callback, json)
}
