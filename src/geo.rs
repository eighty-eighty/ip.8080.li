use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use maxminddb::geoip2;
use maxminddb::Reader;
use md5;
use tar::Archive;

// ─── Geo Cache ──────────────────────────────────────────────────────────────

const CACHE_TTL: Duration = Duration::from_secs(300); // 5 minutes
const CACHE_MAX: usize = 1000;

#[derive(Clone)]
struct CacheEntry {
    resp: super::GeoResponse,
    expires_at: Instant,
}

pub struct Cache {
    items: RwLock<HashMap<String, CacheEntry>>,
}

impl Cache {
    pub fn new() -> Self {
        Cache {
            items: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, ip: &str) -> Option<super::GeoResponse> {
        let items = self.items.read().unwrap();
        if let Some(entry) = items.get(ip) {
            if Instant::now() < entry.expires_at {
                return Some(entry.resp.clone());
            }
        }
        None
    }

    pub fn set(&self, ip: String, resp: super::GeoResponse) {
        let mut items = self.items.write().unwrap();
        if items.len() >= CACHE_MAX {
            // Evict one random entry (good enough for 1000 entries)
            if let Some(key) = items.keys().next().cloned() {
                items.remove(&key);
            }
        }
        items.insert(
            ip,
            CacheEntry {
                resp,
                expires_at: Instant::now() + CACHE_TTL,
            },
        );
    }

    pub fn clear(&self) {
        let mut items = self.items.write().unwrap();
        items.clear();
    }
}

// ─── IPsum Threat Feed ────────────────────────────────────────────────────

const IPSUM_URL: &str =
    "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt";
const IPSUM_FILE: &str = "ipsum.txt";

pub struct IpsumList {
    items: RwLock<HashMap<IpAddr, u32>>,
}

impl IpsumList {
    pub fn new() -> Self {
        IpsumList {
            items: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, addr: &IpAddr) -> u32 {
        let items = self.items.read().unwrap();
        items.get(addr).copied().unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        let items = self.items.read().unwrap();
        items.len()
    }

    pub fn replace(&self, m: HashMap<IpAddr, u32>) {
        let mut items = self.items.write().unwrap();
        *items = m;
    }

    pub fn snapshot(&self) -> HashMap<IpAddr, u32> {
        let items = self.items.read().unwrap();
        items.clone()
    }
}

fn parse_ipsum_line(line: &str) -> Option<(IpAddr, u32)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut parts = line.splitn(2, '\t');
    let addr_str = parts.next()?.trim();
    let score_str = parts.next()?.trim();
    let addr: IpAddr = addr_str.parse().ok()?;
    let score: u32 = score_str.parse().ok()?;
    if score > 0 {
        Some((addr, score))
    } else {
        None
    }
}

// ─── GeoService ─────────────────────────────────────────────────────────────

pub struct GeoService {
    db_path: PathBuf,
    account_id: String,
    license_key: String,
    edition_ids: Vec<String>,
    update_interval: Duration,

    asn_reader: RwLock<Option<Reader<Vec<u8>>>>,
    city_reader: RwLock<Option<Reader<Vec<u8>>>>,
    pub cache: Cache,
    pub ipsum: IpsumList,
    client: reqwest::Client,
}

impl GeoService {
    pub fn new(
        db_path: PathBuf,
        account_id: String,
        license_key: String,
        edition_ids: Vec<String>,
        update_interval: Duration,
    ) -> Self {
        GeoService {
            db_path,
            account_id,
            license_key,
            edition_ids,
            update_interval,
            asn_reader: RwLock::new(None),
            city_reader: RwLock::new(None),
            cache: Cache::new(),
            ipsum: IpsumList::new(),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .user_agent("ip.8080.li/1.0")
                .build()
                .expect("reqwest client"),
        }
    }

    // ── Readers ─────────────────────────────────────────────────────────

    pub fn open_readers(&self) {
        let asn_path = self.db_path.join("GeoLite2-ASN.mmdb");
        let city_path = self.db_path.join("GeoLite2-City.mmdb");

        match Reader::open_readfile(&asn_path) {
            Ok(r) => {
                let mut w = self.asn_reader.write().unwrap();
                *w = Some(r);
            }
            Err(e) => {
                eprintln!("warn: {}: {} (ASN lookups disabled)", asn_path.display(), e);
            }
        }

        match Reader::open_readfile(&city_path) {
            Ok(r) => {
                let mut w = self.city_reader.write().unwrap();
                *w = Some(r);
            }
            Err(e) => {
                eprintln!("warn: {}: {} (city lookups disabled)", city_path.display(), e);
            }
        }

        self.cache.clear();
    }

    // ── Lookup ───────────────────────────────────────────────────────────

    pub fn lookup(&self, ip_str: &str) -> Option<super::GeoResponse> {
        let addr: IpAddr = ip_str.parse().ok()?;

        // Cache hit
        if let Some(cached) = self.cache.get(ip_str) {
            return Some(cached);
        }

        let mut resp = super::GeoResponse::new(ip_str);

        // Threat feed
        let threat = self.ipsum.get(&addr);
        if threat > 0 {
            resp.threat_score = threat as i64;
        }

        let asn = self.asn_reader.read().unwrap();
        let city = self.city_reader.read().unwrap();

        if asn.is_none() && city.is_none() {
            self.cache.set(ip_str.to_string(), resp.clone());
            return Some(resp);
        }

        // ASN lookup
        if let Some(ref reader) = *asn {
            if let Ok(a) = reader.lookup::<geoip2::Asn>(addr) {
                if let Some(num) = a.autonomous_system_number {
                    resp.asn = num as u64;
                }
                resp.as_organization = a
                    .autonomous_system_organization
                    .unwrap_or_default()
                    .to_string();
            }
        }

        // City lookup
        if let Some(ref reader) = *city {
            if let Ok(c) = reader.lookup::<geoip2::City>(addr) {
                if let Some(ref continent) = c.continent {
                    resp.continent_code = continent.code.unwrap_or_default().to_string();
                    resp.continent = continent
                        .names
                        .as_ref()
                        .and_then(|n| n.get("en").cloned())
                        .unwrap_or_default()
                        .to_string();
                }
                if let Some(ref country) = c.country {
                    resp.country_code = country.iso_code.unwrap_or_default().to_string();
                    resp.country = country
                        .names
                        .as_ref()
                        .and_then(|n| n.get("en").cloned())
                        .unwrap_or_default()
                        .to_string();
                }
                if let Some(ref subdivisions) = c.subdivisions {
                    if let Some(s) = subdivisions.first() {
                        resp.region_code = s.iso_code.unwrap_or_default().to_string();
                        resp.region = s
                            .names
                            .as_ref()
                            .and_then(|n| n.get("en").cloned())
                            .unwrap_or_default()
                            .to_string();
                    }
                }
                if let Some(ref city_data) = c.city {
                    resp.city = city_data
                        .names
                        .as_ref()
                        .and_then(|n| n.get("en").cloned())
                        .unwrap_or_default()
                        .to_string();
                }
                if let Some(ref postal) = c.postal {
                    resp.postal_code = postal.code.unwrap_or_default().to_string();
                }
                if let Some(ref loc) = c.location {
                    if let (Some(lat), Some(lon)) = (loc.latitude, loc.longitude) {
                        if lat != 0.0 || lon != 0.0 {
                            resp.latitude = lat;
                            resp.longitude = lon;
                        }
                    }
                    resp.timezone = loc.time_zone.unwrap_or_default().to_string();
                }
            }
        }

        drop(asn);
        drop(city);

        if !resp.country_code.is_empty() {
            resp.flag = super::country_flag(&resp.country_code);
        }

        self.cache.set(ip_str.to_string(), resp.clone());
        Some(resp)
    }

    // ── Database Update ──────────────────────────────────────────────────

    pub async fn update_databases(&self) -> Result<(), String> {
        if self.account_id.is_empty() || self.license_key.is_empty() {
            return Err("GEOIPUPDATE_ACCOUNT_ID and GEOIPUPDATE_LICENSE_KEY required".into());
        }
        if self.edition_ids.is_empty() {
            return Ok(());
        }

        tokio::fs::create_dir_all(&self.db_path)
            .await
            .map_err(|e| format!("mkdir: {}", e))?;

        let edition_ids = self.edition_ids.clone();
        let account_id = self.account_id.clone();
        let license_key = self.license_key.clone();
        let db_path = self.db_path.clone();
        let client = self.client.clone();

        let mut handles = Vec::new();
        for id in &edition_ids {
            let eid = id.clone();
            let aid = account_id.clone();
            let lk = license_key.clone();
            let dp = db_path.clone();
            let cl = client.clone();

            handles.push(tokio::spawn(async move {
                Self::update_one(&cl, &aid, &lk, &eid, &dp).await
            }));
        }

        for h in handles {
            if let Err(e) = h.await.unwrap() {
                eprintln!("  update: {}", e);
            }
        }

        Ok(())
    }

    async fn update_one(
        client: &reqwest::Client,
        account_id: &str,
        license_key: &str,
        edition_id: &str,
        db_path: &Path,
    ) -> Result<(), String> {
        let file_path = db_path.join(format!("{}.mmdb", edition_id));

        // Compute current hash
        let current_md5 = match tokio::fs::read(&file_path).await {
            Ok(data) => format!("{:x}", md5::compute(&data)),
            Err(_) => String::new(),
        };

        // Check metadata
        let (needs_update, date, new_md5) =
            Self::check_metadata(client, account_id, license_key, edition_id, &current_md5)
                .await?;

        if !needs_update {
            eprintln!("  {}: up to date", edition_id);
            return Ok(());
        }

        eprintln!("  {}: downloading update...", edition_id);
        Self::download_edition(client, account_id, license_key, edition_id, &date, &file_path)
            .await?;

        // Verify MD5
        if !new_md5.is_empty() {
            if let Ok(data) = tokio::fs::read(&file_path).await {
                let actual = format!("{:x}", md5::compute(&data));
                if actual != new_md5 {
                    eprintln!(
                        "  {}: MD5 mismatch (expected {}, got {})",
                        edition_id, new_md5, actual
                    );
                } else {
                    eprintln!("  {}: updated", edition_id);
                }
            }
        }

        Ok(())
    }

    async fn check_metadata(
        client: &reqwest::Client,
        account_id: &str,
        license_key: &str,
        edition_id: &str,
        current_md5: &str,
    ) -> Result<(bool, String, String), String> {
        let url = format!(
            "https://updates.maxmind.com/geoip/updates/metadata?edition_id={}",
            urlencoding(edition_id)
        );

        let resp = client
            .get(&url)
            .basic_auth(account_id, Some(license_key))
            .send()
            .await
            .map_err(|e| format!("metadata request: {}", e))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("HTTP {}: {}", status, body));
        }

        #[derive(serde::Deserialize)]
        struct MetadataResponse {
            databases: Vec<DatabaseInfo>,
        }
        #[derive(serde::Deserialize)]
        struct DatabaseInfo {
            date: String,
            md5: String,
        }

        let meta: MetadataResponse = resp
            .json()
            .await
            .map_err(|e| format!("metadata parse: {}", e))?;

        if meta.databases.len() != 1 {
            return Err(format!(
                "expected 1 database, got {}",
                meta.databases.len()
            ));
        }

        let db = &meta.databases[0];
        if !current_md5.is_empty() && current_md5 == db.md5 {
            return Ok((false, String::new(), String::new()));
        }

        Ok((true, db.date.clone(), db.md5.clone()))
    }

    async fn download_edition(
        client: &reqwest::Client,
        account_id: &str,
        license_key: &str,
        edition_id: &str,
        date: &str,
        file_path: &Path,
    ) -> Result<(), String> {
        let date_compact = date.replace('-', "");
        let url = format!(
            "https://updates.maxmind.com/geoip/databases/{}/download?date={}&suffix=tar.gz",
            urlencoding(edition_id),
            date_compact
        );

        let resp = client
            .get(&url)
            .basic_auth(account_id, Some(license_key))
            .send()
            .await
            .map_err(|e| format!("download request: {}", e))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("HTTP {}: {}", status, body));
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("download body: {}", e))?;

        // Extract .mmdb from tar.gz
        let tar = GzDecoder::new(&bytes[..]);
        let mut archive = Archive::new(tar);

        let mut found = false;
        for entry in archive.entries().map_err(|e| format!("tar entries: {}", e))? {
            let mut entry = entry.map_err(|e| format!("tar entry: {}", e))?;
            let path = entry.path().map_err(|e| format!("entry path: {}", e))?;
            if path.extension().map(|e| e == "mmdb").unwrap_or(false) {
                let tmp_path = file_path.with_extension("mmdb.tmp");
                let mut out =
                    std::fs::File::create(&tmp_path).map_err(|e| format!("create tmp: {}", e))?;
                std::io::copy(&mut entry, &mut out)
                    .map_err(|e| format!("copy: {}", e))?;
                drop(out);
                std::fs::rename(&tmp_path, file_path)
                    .map_err(|e| format!("rename: {}", e))?;
                found = true;
                break;
            }
        }

        if !found {
            return Err("no .mmdb file in archive".into());
        }

        Ok(())
    }

    // ── Background Updater ───────────────────────────────────────────────

    pub async fn run_updater(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<()>) {
        // Initial download if missing
        if let Err(e) = self.update_databases().await {
            eprintln!("initial DB download: {}", e);
        }
        self.open_readers();

        let mut interval = tokio::time::interval(self.update_interval);
        interval.tick().await; // skip first immediate tick

        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = interval.tick() => {
                    eprintln!("checking for DB updates...");
                    if let Err(e) = self.update_databases().await {
                        eprintln!("DB update failed: {}", e);
                    } else {
                        self.open_readers();
                    }
                }
            }
        }
    }

    // ── IPsum Fetcher ────────────────────────────────────────────────────

    async fn fetch_ipsum_async(client: &reqwest::Client) -> Result<HashMap<IpAddr, u32>, String> {
        let resp = client
            .get(IPSUM_URL)
            .send()
            .await
            .map_err(|e| format!("IPsum fetch: {}", e))?;

        if !resp.status().is_success() {
            return Err(format!("IPsum HTTP {}", resp.status()));
        }

        let text = resp
            .text()
            .await
            .map_err(|e| format!("IPsum body: {}", e))?;

        let mut m = HashMap::new();
        for line in text.lines() {
            if let Some((addr, score)) = parse_ipsum_line(line) {
                m.insert(addr, score);
            }
        }

        Ok(m)
    }

    pub async fn refresh_ipsum(&self) {
        match Self::fetch_ipsum_async(&self.client).await {
            Ok(m) => {
                let len = m.len();
                self.ipsum.replace(m);
                if let Err(e) = self.save_ipsum() {
                    eprintln!("IPsum: save failed: {}", e);
                }
                eprintln!("IPsum: refreshed {} entries", len);
            }
            Err(e) => {
                eprintln!("IPsum: fetch failed: {}", e);
            }
        }
    }

    pub fn load_ipsum(&self) -> Result<(), String> {
        let path = self.db_path.join(IPSUM_FILE);
        let content =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {}", path.display(), e))?;

        let mut m = HashMap::new();
        for line in content.lines() {
            if let Some((addr, score)) = parse_ipsum_line(line) {
                m.insert(addr, score);
            }
        }

        self.ipsum.replace(m);
        Ok(())
    }

    fn save_ipsum(&self) -> Result<(), String> {
        let path = self.db_path.join(IPSUM_FILE);
        std::fs::create_dir_all(&self.db_path)
            .map_err(|e| format!("mkdir: {}", e))?;

        let mut out = String::new();
        let snapshot = self.ipsum.snapshot();
        out.push_str(&format!("# entries: {}\n", snapshot.len()));
        for (addr, score) in &snapshot {
            out.push_str(&format!("{}\t{}\n", addr, score));
        }

        std::fs::write(&path, &out).map_err(|e| format!("write {}: {}", path.display(), e))?;
        Ok(())
    }

    pub async fn run_ipsum_fetcher(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<()>) {
        // Load cached data first
        match self.load_ipsum() {
            Ok(()) => eprintln!("IPsum: loaded {} entries from cache", self.ipsum.len()),
            Err(e) => eprintln!("IPsum: no cache ({})", e),
        }

        // Then try to get fresh data
        self.refresh_ipsum().await;

        let mut interval = tokio::time::interval(self.update_interval);
        interval.tick().await;

        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = interval.tick() => {
                    self.refresh_ipsum().await;
                }
            }
        }
    }
}

fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", byte));
            }
        }
    }
    out
}
