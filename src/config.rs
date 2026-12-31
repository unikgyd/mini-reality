use crate::reality::ReplayCache;
use crate::vless_enc::{
    derive_client_encryption_from_decryption, generate_vless_enc_pair, parse_vless_decryption,
    VlessEncServer,
};
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use rand::{Rng, RngCore};
use serde::Deserialize;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use x25519_dalek::{PublicKey, StaticSecret};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/mini-reality/config.toml";

#[derive(Debug, Clone, Deserialize)]
pub struct ServerFileConfig {
    #[serde(default)]
    pub server: ServerSection,
    pub reality: RealitySection,
    #[serde(default)]
    pub subscription: SubscriptionSection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerSection {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub public_ip: String,
    #[serde(default)]
    pub workers: usize,
    #[serde(default = "default_max_conn_per_ip")]
    pub max_conn_per_ip: usize,
    #[serde(default = "default_max_rate_per_ip")]
    pub max_rate_per_ip: u32,
    #[serde(default = "default_fallback_idle")]
    pub fallback_idle_timeout_secs: u64,
    #[serde(default = "default_handshake_timeout")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_udp_timeout")]
    pub udp_timeout_secs: u64,
    #[serde(default = "default_max_time_diff")]
    pub max_time_diff_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RealitySection {
    pub uuid: String,
    #[serde(default)]
    pub uuids: Vec<String>,
    pub private_key: String,
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub short_ids: Vec<String>,
    pub sni: String,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub dest: String,
    #[serde(default)]
    pub mldsa65_seed: String,
    #[serde(default)]
    pub mldsa65_verify: String,
    #[serde(default)]
    pub min_client_ver: String,
    #[serde(default)]
    pub max_client_ver: String,
    #[serde(default)]
    pub xver: u8,
    #[serde(default)]
    pub spider_x: String,
    #[serde(default = "default_decryption")]
    pub decryption: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubscriptionSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_sub_listen")]
    pub listen: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub external_links: Vec<String>,
    #[serde(default)]
    pub external_sub_urls: Vec<String>,
}

#[derive(Clone)]
pub struct RuntimeConfig {
    pub listen: SocketAddr,
    pub max_conn_per_ip: usize,
    pub max_rate_per_ip: u32,
    pub fallback_idle_timeout_secs: u64,
    pub handshake_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub udp_timeout_secs: u64,
    pub max_time_diff_secs: u64,
    pub uuids: Vec<[u8; 16]>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub server_names: Vec<String>,
    pub dest: String,
    pub mldsa65_seed: Option<[u8; 32]>,
    pub mldsa65_verify: Option<Vec<u8>>,
    pub min_client_ver: Option<(u8, u8, u8)>,
    pub max_client_ver: Option<(u8, u8, u8)>,
    pub xver: u8,
    pub vless_dec: Option<Arc<VlessEncServer>>,
    pub replay_cache: Arc<ReplayCache>,
}

impl RuntimeConfig {
    pub fn matches_sni(&self, sni: &str) -> bool {
        let lower = sni.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        for pat in &self.server_names {
            if let Some(suffix) = pat.strip_prefix("*.") {
                if let Some(prefix) = lower.strip_suffix(suffix) {
                    if prefix.len() >= 2 && prefix.ends_with('.') {
                        return true;
                    }
                }
            } else if lower == *pat {
                return true;
            }
        }
        false
    }
}

fn default_decryption() -> String {
    "none".to_string()
}

fn default_listen() -> String {
    "0.0.0.0:443".to_string()
}

fn default_max_conn_per_ip() -> usize {
    128
}

fn default_max_rate_per_ip() -> u32 {
    60
}

fn default_fallback_idle() -> u64 {
    45
}

fn default_handshake_timeout() -> u64 {
    5
}

fn default_idle_timeout() -> u64 {
    300
}

fn default_udp_timeout() -> u64 {
    60
}

fn default_max_time_diff() -> u64 {
    120
}

fn default_sub_listen() -> String {
    let port = rand::thread_rng().gen_range(30000..=60000u16);
    format!("0.0.0.0:{port}")
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            public_ip: String::new(),
            workers: 0,
            max_conn_per_ip: default_max_conn_per_ip(),
            max_rate_per_ip: default_max_rate_per_ip(),
            fallback_idle_timeout_secs: default_fallback_idle(),
            handshake_timeout_secs: default_handshake_timeout(),
            idle_timeout_secs: default_idle_timeout(),
            udp_timeout_secs: default_udp_timeout(),
            max_time_diff_secs: default_max_time_diff(),
        }
    }
}

impl Default for SubscriptionSection {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_sub_listen(),
            domain: String::new(),
            token: generate_hex(16),
            external_links: Vec::new(),
            external_sub_urls: Vec::new(),
        }
    }
}

pub fn generate_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    let mut s = String::with_capacity(num_bytes * 2);
    for b in buf {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn generate_x25519_keypair() -> (String, String) {
    let secret = StaticSecret::random_from_rng(rand::thread_rng());
    let public = PublicKey::from(&secret);
    (
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.as_bytes()),
    )
}

pub fn generate_mldsa65_keypair() -> (String, String) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    (
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(pk.into_bytes()),
    )
}

pub fn decode_b64_flexible(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let trimmed = cleaned.trim_end_matches('=');
    let is_std = (trimmed.contains('+') || trimmed.contains('/'))
        && !trimmed.contains('-')
        && !trimmed.contains('_');
    let res = if is_std {
        STANDARD_NO_PAD.decode(trimmed)
    } else {
        URL_SAFE_NO_PAD.decode(trimmed)
    };
    res.map_err(|e| format!("invalid base64: {e}"))
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char '{}'", b as char)),
    }
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let trimmed = s.trim();
    let hex = if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
            return Err(format!("invalid UUID format: '{trimmed}'"));
        }
        trimmed.replace('-', "")
    } else if trimmed.len() == 32 {
        trimmed.to_string()
    } else {
        return Err(format!("invalid UUID length ({})", trimmed.len()));
    };
    let mut out = [0u8; 16];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        out[i] = (hex_val(chunk[0])? << 4) | hex_val(chunk[1])?;
    }
    Ok(out)
}

pub fn parse_key32(s: &str, name: &str) -> Result<[u8; 32], String> {
    let raw = decode_b64_flexible(s).map_err(|e| format!("invalid {name}: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("invalid {name} length: expected 32 bytes, got {}", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn parse_short_id(s: &str) -> Result<[u8; 8], String> {
    let trimmed = s.trim();
    if trimmed.len() > 16 || trimmed.len() % 2 != 0 {
        return Err(format!("invalid short_id '{trimmed}': expected even hex (0..=16 chars)"));
    }
    let mut out = [0u8; 8];
    for (i, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
        out[i] = (hex_val(chunk[0])? << 4) | hex_val(chunk[1])?;
    }
    Ok(out)
}

pub fn parse_client_ver(s: &str) -> Result<Option<(u8, u8, u8)>, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!("invalid client version '{trimmed}': expected A.B or A.B.C"));
    }
    let major: u8 = parts[0]
        .parse()
        .map_err(|_| format!("invalid version major in '{trimmed}'"))?;
    let minor: u8 = parts[1]
        .parse()
        .map_err(|_| format!("invalid version minor in '{trimmed}'"))?;
    let patch: u8 = if parts.len() == 3 {
        parts[2]
            .parse()
            .map_err(|_| format!("invalid version patch in '{trimmed}'"))?
    } else {
        0
    };
    Ok(Some((major, minor, patch)))
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn toml_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn format_string_array(items: &[String]) -> String {
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut s = String::from("[\n");
    for item in items {
        s.push_str(&format!("  \"{}\",\n", toml_escape(item)));
    }
    s.push(']');
    s
}

impl ServerFileConfig {
    pub fn generate_new(
        listen: String,
        public_ip: String,
        sni: String,
        enable_pqv: bool,
        vless_enc_mode: Option<&str>,
    ) -> Result<Self, String> {
        let (priv_k, pub_k) = generate_x25519_keypair();
        let (mldsa_seed, mldsa_verify) = if enable_pqv {
            generate_mldsa65_keypair()
        } else {
            (String::new(), String::new())
        };
        let decryption = match vless_enc_mode {
            None | Some("") | Some("none") => "none".to_string(),
            Some("x25519") => generate_vless_enc_pair("native", false, 600).0,
            Some("mlkem768") => generate_vless_enc_pair("native", true, 600).0,
            Some(other) => {
                return Err(format!(
                    "unsupported --vless-enc '{other}': expected 'x25519' or 'mlkem768'"
                ));
            }
        };
        let dest = if sni.contains(':') {
            sni.clone()
        } else {
            format!("{sni}:443")
        };
        let mut server = ServerSection::default();
        server.listen = listen;
        server.public_ip = public_ip;

        Ok(Self {
            server,
            reality: RealitySection {
                uuid: generate_uuid_v4(),
                uuids: Vec::new(),
                private_key: priv_k,
                public_key: pub_k,
                short_id: generate_hex(4),
                short_ids: Vec::new(),
                sni,
                server_names: Vec::new(),
                dest,
                mldsa65_seed: mldsa_seed,
                mldsa65_verify: mldsa_verify,
                min_client_ver: String::new(),
                max_client_ver: String::new(),
                xver: 0,
                spider_x: String::new(),
                decryption,
            },
            subscription: SubscriptionSection::default(),
        })
    }

    pub fn load_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read {}: {e}", path.as_ref().display()))?;
        toml::from_str(&content).map_err(|e| format!("invalid TOML config: {e}"))
    }

    pub fn to_toml_string(&self) -> String {
        let mut s = format!(
            "[server]\n\
             listen = \"{}\"\n\
             public_ip = \"{}\"\n\
             workers = {}\n\
             max_conn_per_ip = {}\n\
             max_rate_per_ip = {}\n\
             fallback_idle_timeout_secs = {}\n\
             handshake_timeout_secs = {}\n\
             idle_timeout_secs = {}\n\
             udp_timeout_secs = {}\n\
             max_time_diff_secs = {}\n\n\
             [reality]\n\
             uuid = \"{}\"\n\
             uuids = {}\n\
             private_key = \"{}\"\n\
             public_key = \"{}\"\n\
             short_id = \"{}\"\n\
             short_ids = {}\n\
             sni = \"{}\"\n\
             server_names = {}\n\
             dest = \"{}\"\n\
             min_client_ver = \"{}\"\n\
             max_client_ver = \"{}\"\n\
             xver = {}\n\
             spider_x = \"{}\"\n\
             decryption = \"{}\"\n",
            toml_escape(&self.server.listen),
            toml_escape(&self.server.public_ip),
            self.server.workers,
            self.server.max_conn_per_ip,
            self.server.max_rate_per_ip,
            self.server.fallback_idle_timeout_secs,
            self.server.handshake_timeout_secs,
            self.server.idle_timeout_secs,
            self.server.udp_timeout_secs,
            self.server.max_time_diff_secs,
            toml_escape(&self.reality.uuid),
            format_string_array(&self.reality.uuids),
            toml_escape(&self.reality.private_key),
            toml_escape(&self.reality.public_key),
            toml_escape(&self.reality.short_id),
            format_string_array(&self.reality.short_ids),
            toml_escape(&self.reality.sni),
            format_string_array(&self.reality.server_names),
            toml_escape(&self.reality.dest),
            toml_escape(&self.reality.min_client_ver),
            toml_escape(&self.reality.max_client_ver),
            self.reality.xver,
            toml_escape(&self.reality.spider_x),
            toml_escape(&self.reality.decryption),
        );
        if !self.reality.mldsa65_seed.is_empty() {
            s.push_str(&format!(
                "mldsa65_seed = \"{}\"\nmldsa65_verify = \"{}\"\n",
                toml_escape(&self.reality.mldsa65_seed),
                toml_escape(&self.reality.mldsa65_verify),
            ));
        }
        s.push_str(&format!(
            "\n[subscription]\n\
             enabled = {}\n\
             listen = \"{}\"\n\
             domain = \"{}\"\n\
             token = \"{}\"\n\
             external_links = {}\n\
             external_sub_urls = {}\n",
            self.subscription.enabled,
            toml_escape(&self.subscription.listen),
            toml_escape(&self.subscription.domain),
            toml_escape(&self.subscription.token),
            format_string_array(&self.subscription.external_links),
            format_string_array(&self.subscription.external_sub_urls),
        ));
        s
    }

    pub fn save_atomic<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let p = path.as_ref();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
        }
        let tmp = p.with_file_name(format!(
            ".{}.tmp.{}",
            p.file_name().and_then(|n| n.to_str()).unwrap_or("cfg"),
            std::process::id()
        ));
        fs::write(&tmp, self.to_toml_string())
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, p).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("failed to rename {}: {e}", p.display())
        })
    }

    pub fn to_runtime(&self) -> Result<RuntimeConfig, String> {
        let listen: SocketAddr = self
            .server
            .listen
            .parse()
            .map_err(|e| format!("invalid server.listen '{}': {e}", self.server.listen))?;

        let mut uuids = vec![parse_uuid(&self.reality.uuid)?];
        for extra in &self.reality.uuids {
            let u = parse_uuid(extra)?;
            if !uuids.contains(&u) {
                uuids.push(u);
            }
        }

        let private_key = parse_key32(&self.reality.private_key, "reality.private_key")?;
        let _ = parse_key32(&self.reality.public_key, "reality.public_key")?;

        let mut short_ids: Vec<[u8; 8]> = Vec::new();
        if !self.reality.short_id.trim().is_empty() || self.reality.short_ids.is_empty() {
            let sid = parse_short_id(&self.reality.short_id)?;
            if !short_ids.contains(&sid) {
                short_ids.push(sid);
            }
        }
        for extra in &self.reality.short_ids {
            let sid = parse_short_id(extra)?;
            if !short_ids.contains(&sid) {
                short_ids.push(sid);
            }
        }
        if short_ids.is_empty() {
            short_ids.push([0u8; 8]);
        }

        let sni = self.reality.sni.trim().to_string();
        if sni.is_empty() && self.reality.server_names.is_empty() {
            return Err("reality.sni or reality.server_names must not be empty".to_string());
        }
        let mut server_names: Vec<String> = Vec::new();
        if !sni.is_empty() {
            server_names.push(sni.to_ascii_lowercase());
        }
        for extra in &self.reality.server_names {
            let lower = extra.trim().to_ascii_lowercase();
            if !lower.is_empty() && !server_names.contains(&lower) {
                server_names.push(lower);
            }
        }

        let dest = if self.reality.dest.trim().is_empty() {
            let fallback_host = if !sni.is_empty() {
                sni.as_str()
            } else {
                server_names[0].trim_start_matches("*.")
            };
            format!("{fallback_host}:443")
        } else {
            self.reality.dest.trim().to_string()
        };

        if self.reality.xver > 2 {
            return Err(format!("invalid reality.xver {}: expected 0, 1, or 2", self.reality.xver));
        }

        let min_client_ver = parse_client_ver(&self.reality.min_client_ver)?;
        let max_client_ver = parse_client_ver(&self.reality.max_client_ver)?;

        let dec_trimmed = self.reality.decryption.trim();
        let vless_dec = if dec_trimmed.is_empty() || dec_trimmed.eq_ignore_ascii_case("none") {
            None
        } else {
            let dec_cfg = parse_vless_decryption(dec_trimmed)?;
            let srv = VlessEncServer::from_config(&dec_cfg)
                .map_err(|e| format!("invalid reality.decryption: {e}"))?;
            Some(Arc::new(srv))
        };

        let (mldsa65_seed, mldsa65_verify) = if !self.reality.mldsa65_seed.trim().is_empty() {
            let seed = parse_key32(&self.reality.mldsa65_seed, "reality.mldsa65_seed")?;
            let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            (Some(seed), Some(pk.into_bytes().to_vec()))
        } else {
            (None, None)
        };

        Ok(RuntimeConfig {
            listen,
            max_conn_per_ip: self.server.max_conn_per_ip.max(1),
            max_rate_per_ip: self.server.max_rate_per_ip.max(1),
            fallback_idle_timeout_secs: self.server.fallback_idle_timeout_secs.max(5),
            handshake_timeout_secs: self.server.handshake_timeout_secs.max(1),
            idle_timeout_secs: self.server.idle_timeout_secs.max(10),
            udp_timeout_secs: self.server.udp_timeout_secs.max(5),
            max_time_diff_secs: self.server.max_time_diff_secs.max(10),
            uuids,
            private_key,
            short_ids,
            server_names,
            dest,
            mldsa65_seed,
            mldsa65_verify,
            min_client_ver,
            max_client_ver,
            xver: self.reality.xver,
            vless_dec,
            replay_cache: Arc::new(ReplayCache::new()),
        })
    }

    pub fn resolved_workers(&self) -> usize {
        if let Ok(v) = std::env::var("MINI_REALITY_WORKERS") {
            if let Ok(n) = v.trim().parse::<usize>() {
                if n > 0 {
                    return n;
                }
            }
        }
        if self.server.workers > 0 {
            self.server.workers
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        }
    }

    pub fn build_vless_uri(&self) -> String {
        let host = if self.server.public_ip.trim().is_empty() {
            "YOUR_SERVER_IP"
        } else {
            self.server.public_ip.trim()
        };
        let port = self
            .server
            .listen
            .parse::<SocketAddr>()
            .map(|a| a.port())
            .unwrap_or(443);
        let formatted_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let enc_param = derive_client_encryption_from_decryption(&self.reality.decryption)
            .unwrap_or_else(|_| "none".to_string());
        let mut uri = format!(
            "vless://{}@{}:{}?encryption={}&security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=tcp&flow=xtls-rprx-vision",
            self.reality.uuid.trim(),
            formatted_host,
            port,
            enc_param,
            self.reality.sni.trim(),
            self.reality.public_key.trim(),
            self.reality.short_id.trim(),
        );
        if !self.reality.spider_x.trim().is_empty() {
            uri.push_str("&spx=");
            uri.push_str(&percent_encode_query(self.reality.spider_x.trim()));
        }
        if !self.reality.mldsa65_verify.trim().is_empty() {
            uri.push_str("&pqv=");
            uri.push_str(self.reality.mldsa65_verify.trim());
        }
        uri.push_str("#mini-reality");
        uri
    }

    pub fn sub_url(&self) -> String {
        let port = self
            .subscription
            .listen
            .parse::<SocketAddr>()
            .map(|a| a.port())
            .unwrap_or(45892);
        let host = if !self.subscription.domain.trim().is_empty() {
            self.subscription.domain.trim()
        } else if !self.server.public_ip.trim().is_empty() {
            self.server.public_ip.trim()
        } else {
            "YOUR_SERVER_IP"
        };
        format!("http://{}:{}/{}", host, port, self.subscription.token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_roundtrip_and_uri() {
        let mut cfg = ServerFileConfig::generate_new(
            "0.0.0.0:443".to_string(),
            "203.0.113.10".to_string(),
            "www.example.com".to_string(),
            true,
            Some("x25519"),
        )
        .unwrap();
        cfg.reality.server_names = vec!["*.example.com".to_string()];
        cfg.reality.short_ids = vec!["aabbccdd".to_string()];
        cfg.reality.spider_x = "/".to_string();
        cfg.reality.min_client_ver = "1.0.0".to_string();
        cfg.reality.xver = 1;
        let toml = cfg.to_toml_string();
        let parsed: ServerFileConfig = toml::from_str(&toml).unwrap();
        let rt = parsed.to_runtime().unwrap();
        assert!(rt.matches_sni("www.example.com"));
        assert!(rt.matches_sni("sub.example.com"));
        assert!(!rt.matches_sni("example.com"));
        assert!(!rt.matches_sni("evil.com"));
        assert_eq!(rt.dest, "www.example.com:443");
        assert!(rt.mldsa65_seed.is_some());
        assert_eq!(rt.mldsa65_verify.as_ref().unwrap().len(), 1952);
        assert!(rt.vless_dec.is_some());
        assert_eq!(rt.short_ids.len(), 2);
        assert_eq!(rt.xver, 1);
        assert_eq!(rt.min_client_ver, Some((1, 0, 0)));
        let uri = parsed.build_vless_uri();
        assert!(uri.starts_with("vless://"));
        assert!(uri.contains("encryption=mlkem768x25519plus.native.0rtt."));
        assert!(uri.contains("security=reality"));
        assert!(uri.contains("spx=%2F"));
        assert!(uri.contains("pqv="));
        assert!(uri.contains("flow=xtls-rprx-vision"));
    }
}
