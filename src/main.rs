mod geo;
mod server;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

// ─── GeoResponse ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Default)]
pub struct GeoResponse {
    #[serde(rename = "ip")]
    pub ip: String,
    #[serde(rename = "flag", skip_serializing_if = "String::is_empty")]
    pub flag: String,
    #[serde(rename = "continentCode", skip_serializing_if = "String::is_empty")]
    pub continent_code: String,
    #[serde(rename = "continent", skip_serializing_if = "String::is_empty")]
    pub continent: String,
    #[serde(rename = "countryCode", skip_serializing_if = "String::is_empty")]
    pub country_code: String,
    #[serde(rename = "country", skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(rename = "regionCode", skip_serializing_if = "String::is_empty")]
    pub region_code: String,
    #[serde(rename = "region", skip_serializing_if = "String::is_empty")]
    pub region: String,
    #[serde(rename = "city", skip_serializing_if = "String::is_empty")]
    pub city: String,
    #[serde(rename = "postalCode", skip_serializing_if = "String::is_empty")]
    pub postal_code: String,
    #[serde(rename = "latitude", skip_serializing_if = "is_zero_f64")]
    pub latitude: f64,
    #[serde(rename = "longitude", skip_serializing_if = "is_zero_f64")]
    pub longitude: f64,
    #[serde(rename = "timezone", skip_serializing_if = "String::is_empty")]
    pub timezone: String,
    #[serde(rename = "asn", skip_serializing_if = "is_zero_u64")]
    pub asn: u64,
    #[serde(rename = "asOrganization", skip_serializing_if = "String::is_empty")]
    pub as_organization: String,
    #[serde(rename = "threatScore")]
    pub threat_score: i64,
}

fn is_zero_f64(v: &f64) -> bool { *v == 0.0 }
fn is_zero_u64(v: &u64) -> bool { *v == 0 }

impl GeoResponse {
    pub fn new(ip: &str) -> Self {
        GeoResponse {
            ip: ip.to_string(),
            ..Default::default()
        }
    }
}

// ─── Flag Emoji ─────────────────────────────────────────────────────────────

pub fn country_flag(code: &str) -> String {
    if code.len() != 2 {
        return String::new();
    }
    let bytes = code.as_bytes();
    let r1 = bytes[0] as u32 + 0x1F1E6 - b'A' as u32;
    let r2 = bytes[1] as u32 + 0x1F1E6 - b'A' as u32;
    if r1 < 0x1F1E6 || r1 > 0x1F1FF || r2 < 0x1F1E6 || r2 > 0x1F1FF {
        return String::new();
    }
    // U+1F1E6..U+1F1FF are regional indicator symbols (valid Rust chars)
    let c1 = char::from_u32(r1).unwrap_or('�');
    let c2 = char::from_u32(r2).unwrap_or('�');
    format!("{}{}", c1, c2)
}

// ─── Text Output ────────────────────────────────────────────────────────────

pub fn render_text(r: &GeoResponse) -> String {
    // If only IP is present, just print IP
    if !r.ip.is_empty()
        && r.flag.is_empty()
        && r.country_code.is_empty()
        && r.country.is_empty()
        && r.city.is_empty()
        && r.asn == 0
    {
        return format!("{}\n", r.ip);
    }

    let mut out = String::new();
    out.push_str(&format!("ip: {}\n", r.ip));
    if !r.flag.is_empty() {
        out.push_str(&format!("flag: {}\n", r.flag));
    }
    if !r.continent_code.is_empty() {
        out.push_str(&format!("continentCode: {}\n", r.continent_code));
    }
    if !r.continent.is_empty() {
        out.push_str(&format!("continent: {}\n", r.continent));
    }
    if !r.country_code.is_empty() {
        out.push_str(&format!("countryCode: {}\n", r.country_code));
    }
    if !r.country.is_empty() {
        out.push_str(&format!("country: {}\n", r.country));
    }
    if !r.region_code.is_empty() {
        out.push_str(&format!("regionCode: {}\n", r.region_code));
    }
    if !r.region.is_empty() {
        out.push_str(&format!("region: {}\n", r.region));
    }
    if !r.city.is_empty() {
        out.push_str(&format!("city: {}\n", r.city));
    }
    if !r.postal_code.is_empty() {
        out.push_str(&format!("postalCode: {}\n", r.postal_code));
    }
    if r.latitude != 0.0 || r.longitude != 0.0 {
        out.push_str(&format!("latitude: {:.6}\n", r.latitude));
        out.push_str(&format!("longitude: {:.6}\n", r.longitude));
    }
    if !r.timezone.is_empty() {
        out.push_str(&format!("timezone: {}\n", r.timezone));
    }
    if r.asn > 0 {
        out.push_str(&format!("asn: {}\n", r.asn));
    }
    if !r.as_organization.is_empty() {
        out.push_str(&format!("asOrganization: {}\n", r.as_organization));
    }
    out.push_str(&format!("threatScore: {}\n", r.threat_score));
    out
}

// ─── XML Output ─────────────────────────────────────────────────────────────

pub fn render_xml(r: &GeoResponse) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<response>\n");
    xml_field(&mut out, "ip", &r.ip, 1);
    xml_field(&mut out, "flag", &r.flag, 1);
    xml_field(&mut out, "continentCode", &r.continent_code, 1);
    xml_field(&mut out, "continent", &r.continent, 1);
    xml_field(&mut out, "countryCode", &r.country_code, 1);
    xml_field(&mut out, "country", &r.country, 1);
    xml_field(&mut out, "regionCode", &r.region_code, 1);
    xml_field(&mut out, "region", &r.region, 1);
    xml_field(&mut out, "city", &r.city, 1);
    xml_field(&mut out, "postalCode", &r.postal_code, 1);
    if r.latitude != 0.0 || r.longitude != 0.0 {
        xml_field(&mut out, "latitude", &format!("{:.6}", r.latitude), 1);
        xml_field(&mut out, "longitude", &format!("{:.6}", r.longitude), 1);
    }
    xml_field(&mut out, "timezone", &r.timezone, 1);
    if r.asn > 0 {
        xml_field(&mut out, "asn", &format!("{}", r.asn), 1);
    }
    xml_field(&mut out, "asOrganization", &r.as_organization, 1);
    out.push_str(&format!(
        "  <threatScore>{}</threatScore>\n",
        escape_xml(&format!("{}", r.threat_score))
    ));
    out.push_str("</response>\n");
    out
}

fn xml_field(out: &mut String, tag: &str, value: &str, indent: usize) {
    if value.is_empty() || value == "0" {
        return;
    }
    let pad = "  ".repeat(indent);
    out.push_str(&format!(
        "{}<{}>{}</{}>\n",
        pad,
        tag,
        escape_xml(value),
        tag
    ));
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

// ─── Config ─────────────────────────────────────────────────────────────────

struct Config {
    port: String,
    db_path: PathBuf,
    account_id: String,
    license_key: String,
    edition_ids: Vec<String>,
    update_interval: Duration,
    powered_by: String,
    debug: bool,
}

fn default_db_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".config").join("ip.8080.li")
    } else {
        PathBuf::from(".data/db")
    }
}

fn load_config() -> Config {
    let update_interval = match std::env::var("GEOIPUPDATE_FREQUENCY") {
        Ok(f) => {
            if let Ok(h) = f.parse::<u64>() {
                Duration::from_secs(h * 3600)
            } else {
                Duration::from_secs(168 * 3600)
            }
        }
        Err(_) => Duration::from_secs(168 * 3600),
    };

    let edition_ids = match std::env::var("GEOIPUPDATE_EDITION_IDS") {
        Ok(ids) => ids.split_whitespace().map(|s| s.to_string()).collect(),
        Err(_) => Vec::new(),
    };

    Config {
        port: std::env::var("PORT").unwrap_or_else(|_| "3000".to_string()),
        db_path: std::env::var("GEOIPUPDATE_DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| default_db_path()),
        account_id: std::env::var("GEOIPUPDATE_ACCOUNT_ID").unwrap_or_default(),
        license_key: std::env::var("GEOIPUPDATE_LICENSE_KEY").unwrap_or_default(),
        edition_ids,
        update_interval,
        powered_by: std::env::var("POWERED_BY").unwrap_or_default(),
        debug: std::env::var("DEBUG")
            .unwrap_or_else(|_| "true".to_string())
            == "true",
    }
}

// ─── CLI Argument Parsing ───────────────────────────────────────────────────

fn print_usage() {
    eprintln!(
        "Usage: ip.8080.li [options] [<ip> | serve]

CLI mode — look up an IP:
  <ip>                      IP address to look up (positional or --ip flag)
  --ip <addr>               IP address to look up
  --format <fmt>            Output format: text, json, jsonp, xml (default: text)
  --callback <name>         JSONP callback name (default: \"callback\")
  --db-path <dir>           GeoIP database directory path

Server mode — start HTTP server:
  serve                     Start HTTP server
  --host <addr>             Bind address (default: 0.0.0.0)
  --port <port>             Port (default: from PORT env or 3000)
  --db-path <dir>           GeoIP database directory path

Other:
  -h, --help                Show this help
  -v, --version             Show version
"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let raw: Vec<&str> = args.iter().skip(1).map(|s| s.as_str()).collect();

    if raw.is_empty() {
        print_usage();
        return;
    }

    match raw[0] {
        "-h" | "--help" | "help" => {
            print_usage();
            return;
        }
        "-v" | "--version" => {
            println!("{}", VERSION);
            return;
        }
        "serve" => {
            run_serve(&raw[1..]);
            return;
        }
        _ => {}
    }

    run_cli(&raw);
}

fn run_cli(args: &[&str]) {
    let mut lookup_ip = String::new();
    let mut format = String::from("text");
    let mut callback = String::from("callback");
    let mut db_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        match a {
            "--ip" if i + 1 < args.len() => {
                i += 1;
                lookup_ip = args[i].to_string();
            }
            a if a.starts_with("--ip=") => {
                lookup_ip = a[5..].to_string();
            }
            "--format" if i + 1 < args.len() => {
                i += 1;
                format = args[i].to_string();
            }
            a if a.starts_with("--format=") => {
                format = a[9..].to_string();
            }
            "--callback" if i + 1 < args.len() => {
                i += 1;
                callback = args[i].to_string();
            }
            a if a.starts_with("--callback=") => {
                callback = a[11..].to_string();
            }
            "--db-path" if i + 1 < args.len() => {
                i += 1;
                db_path = Some(args[i].to_string());
            }
            a if a.starts_with("--db-path=") => {
                db_path = Some(a[10..].to_string());
            }
            "--update" => {
                // no-op: data always fetched in CLI mode
            }
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "-v" | "--version" => {
                println!("{}", VERSION);
                return;
            }
            s if !s.starts_with('-') && lookup_ip.is_empty() => {
                lookup_ip = s.to_string();
            }
            _ => {
                eprintln!("error: unknown flag {}", a);
                print_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if lookup_ip.is_empty() {
        eprintln!("error: IP address required");
        print_usage();
        std::process::exit(2);
    }

    let mut cfg = load_config();
    if let Some(dp) = db_path {
        cfg.db_path = PathBuf::from(dp);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    let geo = Arc::new(geo::GeoService::new(
        cfg.db_path,
        cfg.account_id,
        cfg.license_key,
        cfg.edition_ids,
        cfg.update_interval,
    ));

    // Run database update (blocking in current thread)
    rt.block_on(geo.update_databases()).ok();
    geo.open_readers();

    geo.load_ipsum().ok();
    rt.block_on(geo.refresh_ipsum());

    let resp = geo.lookup(&lookup_ip).unwrap_or_else(|| GeoResponse::new(&lookup_ip));

    match format.as_str() {
        "json" => print!("{}", server::render_json(&resp)),
        "jsonp" => print!("{}", server::render_jsonp(&resp, &callback)),
        "xml" => print!("{}", render_xml(&resp)),
        _ => print!("{}", render_text(&resp)),
    }
}

fn run_serve(args: &[&str]) {
    let mut host = String::from("0.0.0.0");
    let mut port: Option<String> = None;
    let mut db_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        match a {
            "--host" if i + 1 < args.len() => {
                i += 1;
                host = args[i].to_string();
            }
            a if a.starts_with("--host=") => {
                host = a[7..].to_string();
            }
            "--port" if i + 1 < args.len() => {
                i += 1;
                port = Some(args[i].to_string());
            }
            a if a.starts_with("--port=") => {
                port = Some(a[7..].to_string());
            }
            "--db-path" if i + 1 < args.len() => {
                i += 1;
                db_path = Some(args[i].to_string());
            }
            a if a.starts_with("--db-path=") => {
                db_path = Some(a[10..].to_string());
            }
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "-v" | "--version" => {
                println!("{}", VERSION);
                return;
            }
            _ => {
                eprintln!("serve: unknown flag {}", a);
                print_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let mut cfg = load_config();
    if let Some(ref dp) = db_path {
        cfg.db_path = PathBuf::from(dp);
    }
    if let Some(p) = port {
        cfg.port = p;
    }

    let powered_by = if cfg.powered_by.is_empty() {
        format!("{}:{}", host, cfg.port)
    } else {
        cfg.powered_by.clone()
    };

    let rt = tokio::runtime::Runtime::new().expect("runtime");

    let geo = Arc::new(geo::GeoService::new(
        cfg.db_path,
        cfg.account_id,
        cfg.license_key,
        cfg.edition_ids,
        cfg.update_interval,
    ));

    // Shutdown channel
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());

    // Spawn background updaters
    let geo_updater = geo.clone();
    let rx1 = shutdown_rx.clone();
    rt.spawn(async move {
        geo_updater.run_updater(rx1).await;
    });

    let geo_ipsum = geo.clone();
    let rx2 = shutdown_rx;
    rt.spawn(async move {
        geo_ipsum.run_ipsum_fetcher(rx2).await;
    });

    // Run HTTP server on the runtime
    rt.block_on(server::run_server(
        &host,
        &cfg.port,
        db_path,
        powered_by,
        cfg.debug,
        geo,
    ));

    // Shutdown background tasks
    let _ = shutdown_tx.send(());
}

// ponytail: set via env CARGO_PKG_VERSION at build time, override with IP8080LI_VERSION env
const VERSION: &str = {
    if let Some(v) = option_env!("IP8080LI_VERSION") {
        v
    } else {
        env!("CARGO_PKG_VERSION")
    }
};
