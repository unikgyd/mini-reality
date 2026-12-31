use crate::config::RuntimeConfig;
use crate::tls_crypto::{
    constant_time_eq, crypto_err, empty_hash, hkdf_expand_label, hkdf_extract, hmac_verify_data,
    CipherSuite, TrafficKeys, Transcript, CONTENT_ALERT, CONTENT_APPLICATION_DATA,
    CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE, GROUP_X25519, GROUP_X25519_MLKEM768,
    HS_CERTIFICATE, HS_CERTIFICATE_VERIFY, HS_CLIENT_HELLO, HS_ENCRYPTED_EXTENSIONS, HS_FINISHED,
    HS_KEY_UPDATE, HS_SERVER_HELLO, SIG_ED25519, TLS_RECORD_HEADER_LEN,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, Signer as MlDsaSigner};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Encapsulate;
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::RngCore;
use sha2::{Sha256, Sha512};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

const MAX_CLIENT_HELLO_BYTES: usize = 16384;
const MAX_TLS_RECORD_BODY: usize = 18432;
const DIRECT_BUF_SIZE: usize = 65536;
const REPLAY_CACHE_SOFT: usize = 8192;
const REPLAY_CACHE_HARD: usize = 16384;

pub struct ReplayCache {
    seen: Mutex<HashMap<[u8; 16], i64>>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if `token` is fresh and inserted; `false` on replay or cache saturation.
    pub fn check_and_insert(&self, token: [u8; 16], now: i64, ttl: i64) -> bool {
        let mut map = self.seen.lock().unwrap();
        if let Some(&exp) = map.get(&token) {
            if exp > now {
                return false;
            }
        }
        if map.len() >= REPLAY_CACHE_SOFT {
            map.retain(|_, &mut exp| exp > now);
        }
        if map.len() >= REPLAY_CACHE_HARD {
            return false;
        }
        map.insert(token, now.saturating_add(ttl));
        true
    }
}

pub enum AcceptOutcome {
    Authenticated(ServerRealityStream),
    Fallback {
        client: TcpStream,
        initial_bytes: Vec<u8>,
    },
}

pub struct ServerRealityStream {
    stream: TcpStream,
    raw_buf: Vec<u8>,
    client_keys: TrafficKeys,
    server_keys: TrafficKeys,
}

pub struct ServerRealityReader {
    read_half: OwnedReadHalf,
    raw_buf: Vec<u8>,
    client_keys: TrafficKeys,
    direct_copy: bool,
    direct_buf: Vec<u8>,
}

pub struct ServerRealityWriter {
    write_half: OwnedWriteHalf,
    server_keys: TrafficKeys,
    direct_copy: bool,
    enc_scratch: Vec<u8>,
}

impl ServerRealityStream {
    pub fn into_split(self) -> (ServerRealityReader, ServerRealityWriter) {
        let (read_half, write_half) = self.stream.into_split();
        (
            ServerRealityReader {
                read_half,
                raw_buf: self.raw_buf,
                client_keys: self.client_keys,
                direct_copy: false,
                direct_buf: vec![0u8; DIRECT_BUF_SIZE],
            },
            ServerRealityWriter {
                write_half,
                server_keys: self.server_keys,
                direct_copy: false,
                enc_scratch: Vec::with_capacity(DIRECT_BUF_SIZE + 512),
            },
        )
    }
}

impl ServerRealityReader {
    pub fn enable_direct_copy(&mut self) -> Vec<u8> {
        self.direct_copy = true;
        std::mem::take(&mut self.raw_buf)
    }

    pub async fn read_record_bytes(&mut self) -> io::Result<Vec<u8>> {
        if self.direct_copy {
            if !self.raw_buf.is_empty() {
                return Ok(std::mem::take(&mut self.raw_buf));
            }
            let n = self.read_half.read(&mut self.direct_buf).await?;
            if n == 0 {
                return Ok(Vec::new());
            }
            return Ok(self.direct_buf[..n].to_vec());
        }

        loop {
            while self.raw_buf.len() < TLS_RECORD_HEADER_LEN {
                let n = self.read_half.read(&mut self.direct_buf[..16384]).await?;
                if n == 0 {
                    if self.raw_buf.is_empty() {
                        return Ok(Vec::new());
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated TLS record header",
                    ));
                }
                self.raw_buf.extend_from_slice(&self.direct_buf[..n]);
            }

            let mut header = [0u8; 5];
            header.copy_from_slice(&self.raw_buf[..5]);
            let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if body_len > MAX_TLS_RECORD_BODY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TLS record body too large: {body_len}"),
                ));
            }

            let total = TLS_RECORD_HEADER_LEN + body_len;
            while self.raw_buf.len() < total {
                let n = self.read_half.read(&mut self.direct_buf[..16384]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated TLS record body",
                    ));
                }
                self.raw_buf.extend_from_slice(&self.direct_buf[..n]);
            }

            let tail = self.raw_buf.split_off(total);
            let mut body = self.raw_buf.split_off(TLS_RECORD_HEADER_LEN);
            self.raw_buf = tail;

            match header[0] {
                CONTENT_CHANGE_CIPHER_SPEC => continue,
                CONTENT_ALERT => {
                    let desc = body.get(1).copied().unwrap_or(0);
                    if desc == 0 {
                        return Ok(Vec::new());
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("plaintext TLS alert: desc={desc}"),
                    ));
                }
                CONTENT_APPLICATION_DATA => {
                    let (inner_type, plain) =
                        self.client_keys.decrypt_record_in_place(&header, &mut body)?;
                    match inner_type {
                        CONTENT_APPLICATION_DATA => {
                            if !plain.is_empty() {
                                let len = plain.len();
                                body.truncate(len);
                                return Ok(body);
                            }
                        }
                        CONTENT_HANDSHAKE => {
                            if plain.len() >= 5 && plain[0] == HS_KEY_UPDATE {
                                self.client_keys.update_traffic_secret()?;
                            }
                            continue;
                        }
                        CONTENT_ALERT => {
                            let desc = plain.get(1).copied().unwrap_or(0);
                            if desc == 0 {
                                return Ok(Vec::new());
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!("TLS alert: desc={desc}"),
                            ));
                        }
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected inner TLS record type {other}"),
                            ));
                        }
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected outer TLS record type {other}"),
                    ));
                }
            }
        }
    }
}

impl ServerRealityWriter {
    pub fn enable_direct_copy(&mut self) {
        self.direct_copy = true;
    }

    pub async fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.direct_copy {
            return self.write_half.write_all(data).await;
        }
        self.enc_scratch.clear();
        for chunk in data.chunks(16384) {
            self.server_keys
                .encrypt_record_into(CONTENT_APPLICATION_DATA, chunk, &mut self.enc_scratch)?;
        }
        self.write_half.write_all(&self.enc_scratch).await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        if !self.direct_copy {
            if let Ok(rec) = self.server_keys.encrypt_record(CONTENT_ALERT, &[1, 0]) {
                let _ = self.write_half.write_all(&rec).await;
            }
        }
        self.write_half.shutdown().await
    }
}

struct ParsedClientHello {
    ch_hs: Vec<u8>,
    client_random: [u8; 32],
    session_id: [u8; 32],
    session_id_offset: usize,
    cipher_suites: Vec<u16>,
    sni: Option<String>,
    alpn_h2: bool,
    offers_tls13: bool,
    x25519_pub: Option<[u8; 32]>,
    mlkem768_share: Option<Vec<u8>>, // 1184B ek + 32B x25519_pub = 1216B
}

fn parse_client_hello(ch_hs: Vec<u8>) -> Option<ParsedClientHello> {
    if ch_hs.len() < 4 + 2 + 32 + 1 {
        return None;
    }
    if ch_hs[0] != HS_CLIENT_HELLO {
        return None;
    }
    let body_len =
        ((ch_hs[1] as usize) << 16) | ((ch_hs[2] as usize) << 8) | (ch_hs[3] as usize);
    if 4 + body_len != ch_hs.len() {
        return None;
    }

    let mut pos = 4 + 2; // legacy_version
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&ch_hs[pos..pos + 32]);
    pos += 32;

    let sid_len = ch_hs[pos] as usize;
    pos += 1;
    if sid_len != 32 || pos + 32 > ch_hs.len() {
        return None;
    }
    let session_id_offset = pos;
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&ch_hs[pos..pos + 32]);
    pos += 32;

    if pos + 2 > ch_hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
    pos += 2;
    if cs_len % 2 != 0 || pos + cs_len > ch_hs.len() {
        return None;
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for c in ch_hs[pos..pos + cs_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([c[0], c[1]]));
    }
    pos += cs_len;

    if pos + 1 > ch_hs.len() {
        return None;
    }
    let comp_len = ch_hs[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > ch_hs.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_len != ch_hs.len() {
        return None;
    }

    let mut sni = None;
    let mut alpn_h2 = false;
    let mut offers_tls13 = false;
    let mut x25519_pub = None;
    let mut mlkem768_share = None;

    let end = pos + ext_len;
    while pos + 4 <= end {
        let ext_id = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]);
        let len = u16::from_be_bytes([ch_hs[pos + 2], ch_hs[pos + 3]]) as usize;
        pos += 4;
        if pos + len > end {
            return None;
        }
        let body = &ch_hs[pos..pos + len];
        pos += len;

        match ext_id {
            0x0000 => {
                // server_name
                if body.len() >= 5 {
                    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    if 2 + list_len <= body.len() && body[2] == 0x00 {
                        let name_len = u16::from_be_bytes([body[3], body[4]]) as usize;
                        if 5 + name_len <= body.len() {
                            if let Ok(name) = std::str::from_utf8(&body[5..5 + name_len]) {
                                sni = Some(name.to_string());
                            }
                        }
                    }
                }
            }
            0x0010 => {
                // ALPN
                if body.len() >= 2 {
                    let mut p = 2;
                    let list_end = (2 + u16::from_be_bytes([body[0], body[1]]) as usize).min(body.len());
                    while p < list_end {
                        let plen = body[p] as usize;
                        p += 1;
                        if p + plen > list_end {
                            break;
                        }
                        if &body[p..p + plen] == b"h2" {
                            alpn_h2 = true;
                        }
                        p += plen;
                    }
                }
            }
            0x002b => {
                // supported_versions
                if body.len() >= 3 {
                    let vlen = body[0] as usize;
                    if 1 + vlen <= body.len() && vlen % 2 == 0 {
                        for v in body[1..1 + vlen].chunks_exact(2) {
                            if v == [0x03, 0x04] {
                                offers_tls13 = true;
                            }
                        }
                    }
                }
            }
            0x0033 => {
                // key_share
                if body.len() >= 2 {
                    let slen = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut p = 2;
                    let send = (2 + slen).min(body.len());
                    while p + 4 <= send {
                        let group = u16::from_be_bytes([body[p], body[p + 1]]);
                        let klen = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
                        p += 4;
                        if p + klen > send {
                            break;
                        }
                        let kdata = &body[p..p + klen];
                        p += klen;
                        if group == GROUP_X25519 && klen == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(kdata);
                            x25519_pub = Some(arr);
                        } else if group == GROUP_X25519_MLKEM768 && klen == 1184 + 32 {
                            mlkem768_share = Some(kdata.to_vec());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Some(ParsedClientHello {
        ch_hs,
        client_random,
        session_id,
        session_id_offset,
        cipher_suites,
        sni,
        alpn_h2,
        offers_tls13,
        x25519_pub,
        mlkem768_share,
    })
}

fn verify_reality_auth(
    ch: &ParsedClientHello,
    config: &RuntimeConfig,
) -> Option<[u8; 32]> {
    if !ch.offers_tls13 {
        return None;
    }
    let sni = ch.sni.as_deref()?;
    if !config.matches_sni(sni) {
        return None;
    }

    let server_priv = StaticSecret::from(config.private_key);
    let mut candidate_pubs: Vec<[u8; 32]> = Vec::with_capacity(2);
    if let Some(p) = ch.x25519_pub {
        candidate_pubs.push(p);
    }
    if let Some(ref hybrid) = ch.mlkem768_share {
        if hybrid.len() == 1216 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&hybrid[1184..1216]);
            candidate_pubs.push(arr);
        }
    }
    if candidate_pubs.is_empty() {
        return None;
    }

    let mut ch_aad = ch.ch_hs.clone();
    ch_aad[ch.session_id_offset..ch.session_id_offset + 32].fill(0);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;

    for pub_bytes in candidate_pubs {
        let shared = server_priv.diffie_hellman(&PublicKey::from(pub_bytes));
        let hk = Hkdf::<Sha256>::new(Some(&ch.client_random[0..20]), shared.as_bytes());
        let mut auth_key = [0u8; 32];
        if hk.expand(b"REALITY", &mut auth_key).is_err() {
            continue;
        }

        let aead = match Aes256Gcm::new_from_slice(&auth_key) {
            Ok(a) => a,
            Err(_) => continue,
        };
        let plain = match aead.decrypt(
            Nonce::from_slice(&ch.client_random[20..32]),
            Payload {
                msg: &ch.session_id,
                aad: &ch_aad,
            },
        ) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if plain.len() != 16 {
            continue;
        }

        let client_ver = (plain[0], plain[1], plain[2]);
        if let Some(min_v) = config.min_client_ver {
            if client_ver < min_v {
                return None;
            }
        }
        if let Some(max_v) = config.max_client_ver {
            if client_ver > max_v {
                return None;
            }
        }

        let ts = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]) as i64;
        let diff = (now_secs - ts).unsigned_abs();
        if diff > config.max_time_diff_secs {
            return None;
        }

        let mut sid_matched = false;
        for allowed_sid in &config.short_ids {
            sid_matched |= constant_time_eq(&plain[8..16], allowed_sid);
        }
        if !sid_matched {
            return None;
        }

        let mut replay_token = [0u8; 16];
        replay_token.copy_from_slice(&ch.session_id[..16]);
        if !config
            .replay_cache
            .check_and_insert(replay_token, now_secs, config.max_time_diff_secs as i64)
        {
            return None;
        }
        return Some(auth_key);
    }

    None
}

/// Convert UNIX epoch seconds to X.509 UTCTime (`YYMMDDHHMMSSZ`, Howard Hinnant civil-from-days).
fn format_utctime(epoch_secs: i64) -> [u8; 13] {
    let days = epoch_secs.div_euclid(86400);
    let secs_of_day = epoch_secs.rem_euclid(86400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let yy = (year % 100) as u8;

    let s = format!("{yy:02}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z");
    let mut out = [0u8; 13];
    out.copy_from_slice(s.as_bytes());
    out
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

/// Build minimal X.509 v3 Ed25519 leaf certificate matching `mini-vless` & Xray REALITY verification:
/// - `signature = HMAC-SHA512(auth_key, ed25519_pub)` (64B)
/// - optional first extension: `ML-DSA-65(sk, HMAC-SHA512(auth_key, ed25519_pub || ch_hs || sh_hs))`
fn build_reality_cert_der(
    auth_key: &[u8; 32],
    ed25519_pub: &[u8; 32],
    ch_hs: &[u8],
    sh_hs: &[u8],
    mldsa65_seed: Option<&[u8; 32]>,
) -> io::Result<Vec<u8>> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).map_err(crypto_err)?;
    mac.update(ed25519_pub);
    let cert_sig = mac.clone().finalize().into_bytes();

    // AlgorithmIdentifier: Ed25519 (OID 1.3.101.112 = 2b 65 70)
    let ed_oid = der_tlv(0x06, &[0x2b, 0x65, 0x70]);
    let alg_id = der_tlv(0x30, &ed_oid);

    // TBSCertificate
    let mut tbs_body = Vec::with_capacity(3800);
    // [0] EXPLICIT version v3 (INTEGER 2)
    tbs_body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    // serialNumber INTEGER 1
    tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]);
    // signature AlgorithmIdentifier
    tbs_body.extend_from_slice(&alg_id);
    // issuer: empty Name SEQUENCE {}
    tbs_body.extend_from_slice(&[0x30, 0x00]);
    // validity: dynamic UTCTime (now - 1d .. now + 7d)
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1767225600);
    let nb_bytes = format_utctime(now_secs - 86400);
    let na_bytes = format_utctime(now_secs + 7 * 86400);
    let nb = der_tlv(0x17, &nb_bytes);
    let na = der_tlv(0x17, &na_bytes);
    let mut val_body = Vec::with_capacity(nb.len() + na.len());
    val_body.extend_from_slice(&nb);
    val_body.extend_from_slice(&na);
    tbs_body.extend_from_slice(&der_tlv(0x30, &val_body));
    // subject: empty Name SEQUENCE {}
    tbs_body.extend_from_slice(&[0x30, 0x00]);
    // subjectPublicKeyInfo
    let mut pk_bits = Vec::with_capacity(33);
    pk_bits.push(0x00);
    pk_bits.extend_from_slice(ed25519_pub);
    let mut spki_body = Vec::with_capacity(alg_id.len() + 35);
    spki_body.extend_from_slice(&alg_id);
    spki_body.extend_from_slice(&der_tlv(0x03, &pk_bits));
    tbs_body.extend_from_slice(&der_tlv(0x30, &spki_body));

    // Optional [3] EXPLICIT extensions containing ML-DSA-65 signature as FIRST extension
    if let Some(seed) = mldsa65_seed {
        mac.update(ch_hs);
        mac.update(sh_hs);
        let digest = mac.finalize().into_bytes();
        let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        let pq_sig = sk.try_sign(&digest, &[]).map_err(crypto_err)?;

        // Private enterprise OID placeholder (1.3.6.1.4.1.99999.1)
        let ext_oid = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01]);
        let ext_val = der_tlv(0x04, &pq_sig);
        let mut ext_body = Vec::with_capacity(ext_oid.len() + ext_val.len());
        ext_body.extend_from_slice(&ext_oid);
        ext_body.extend_from_slice(&ext_val);
        let ext_seq = der_tlv(0x30, &ext_body);
        let exts_seq = der_tlv(0x30, &ext_seq);
        tbs_body.extend_from_slice(&der_tlv(0xa3, &exts_seq));
    }

    let tbs = der_tlv(0x30, &tbs_body);
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(&cert_sig);

    let mut cert_body = Vec::with_capacity(tbs.len() + alg_id.len() + 68);
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&alg_id);
    cert_body.extend_from_slice(&der_tlv(0x03, &sig_bits));
    Ok(der_tlv(0x30, &cert_body))
}

fn wrap_hs_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.push(((body.len() >> 16) & 0xff) as u8);
    out.push(((body.len() >> 8) & 0xff) as u8);
    out.push((body.len() & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn build_server_hello(
    session_id: &[u8; 32],
    suite: CipherSuite,
    key_share_group: u16,
    key_share_data: &[u8],
) -> Vec<u8> {
    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);

    // Extensions: supported_versions (TLS 1.3) + key_share
    let mut exts = Vec::with_capacity(14 + key_share_data.len());
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    let ks_len = 4 + key_share_data.len();
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&(ks_len as u16).to_be_bytes());
    exts.extend_from_slice(&key_share_group.to_be_bytes());
    exts.extend_from_slice(&(key_share_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(key_share_data);

    let mut body = Vec::with_capacity(2 + 32 + 1 + 32 + 3 + 2 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&suite.to_u16().to_be_bytes());
    body.push(0x00); // compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_hs_msg(HS_SERVER_HELLO, &body)
}

/// Read a (possibly multi-record fragmented) TLS ClientHello while preserving every raw wire byte.
async fn read_initial_client_hello(
    stream: &mut TcpStream,
    timeout: Duration,
) -> io::Result<(Vec<u8>, Option<Vec<u8>>, Vec<u8>)> {
    let mut raw_wire = Vec::with_capacity(2048);
    let mut hs_reasm = Vec::with_capacity(2048);
    let mut scan_pos = 0usize;
    let mut expected_hs_total: Option<usize> = None;
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        while raw_wire.len() - scan_pos >= TLS_RECORD_HEADER_LEN {
            let rec_type = raw_wire[scan_pos];
            let rec_major = raw_wire[scan_pos + 1];
            if rec_type != CONTENT_HANDSHAKE || rec_major != 0x03 {
                return Ok((raw_wire, None, Vec::new()));
            }
            let rec_len =
                u16::from_be_bytes([raw_wire[scan_pos + 3], raw_wire[scan_pos + 4]]) as usize;
            if rec_len > MAX_CLIENT_HELLO_BYTES {
                return Ok((raw_wire, None, Vec::new()));
            }
            let rec_total = TLS_RECORD_HEADER_LEN + rec_len;
            if raw_wire.len() - scan_pos < rec_total {
                break;
            }
            hs_reasm.extend_from_slice(&raw_wire[scan_pos + TLS_RECORD_HEADER_LEN..scan_pos + rec_total]);
            scan_pos += rec_total;

            if expected_hs_total.is_none() && hs_reasm.len() >= 4 {
                if hs_reasm[0] != HS_CLIENT_HELLO {
                    return Ok((raw_wire, None, Vec::new()));
                }
                let body_len = ((hs_reasm[1] as usize) << 16)
                    | ((hs_reasm[2] as usize) << 8)
                    | (hs_reasm[3] as usize);
                if 4 + body_len > MAX_CLIENT_HELLO_BYTES {
                    return Ok((raw_wire, None, Vec::new()));
                }
                expected_hs_total = Some(4 + body_len);
            }
            if let Some(target) = expected_hs_total {
                if hs_reasm.len() >= target {
                    if hs_reasm.len() > target {
                        return Ok((raw_wire, None, Vec::new()));
                    }
                    let leftover = raw_wire[scan_pos..].to_vec();
                    return Ok((raw_wire, Some(hs_reasm), leftover));
                }
            }
        }

        if raw_wire.len() >= MAX_CLIENT_HELLO_BYTES {
            return Ok((raw_wire, None, Vec::new()));
        }

        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ClientHello read timeout",
            ));
        }
        let n = tokio::time::timeout(remain, stream.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ClientHello read timeout"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before ClientHello",
            ));
        }
        raw_wire.extend_from_slice(&tmp[..n]);
    }
}

pub async fn accept_reality_or_fallback(
    mut stream: TcpStream,
    config: &RuntimeConfig,
) -> io::Result<AcceptOutcome> {
    let hs_timeout = Duration::from_secs(config.handshake_timeout_secs);
    let (raw_wire, ch_hs_opt, mut raw_buf) = read_initial_client_hello(&mut stream, hs_timeout).await?;

    let Some(ch_hs) = ch_hs_opt else {
        return Ok(AcceptOutcome::Fallback {
            client: stream,
            initial_bytes: raw_wire,
        });
    };
    let Some(ch) = parse_client_hello(ch_hs) else {
        return Ok(AcceptOutcome::Fallback {
            client: stream,
            initial_bytes: raw_wire,
        });
    };
    let Some(auth_key) = verify_reality_auth(&ch, config) else {
        return Ok(AcceptOutcome::Fallback {
            client: stream,
            initial_bytes: raw_wire,
        });
    };
    let Some(suite) = CipherSuite::select_preferred(&ch.cipher_suites) else {
        return Ok(AcceptOutcome::Fallback {
            client: stream,
            initial_bytes: raw_wire,
        });
    };

    // Perform key agreement (prefer hybrid post-quantum X25519MLKEM768)
    let (ks_group, ks_data, shared_secret): (u16, Vec<u8>, Vec<u8>) =
        if let Some(ref hybrid) = ch.mlkem768_share {
            type Ek = <MlKem768 as KemCore>::EncapsulationKey;
            let ek_encoded = match Encoded::<Ek>::try_from(&hybrid[..1184]) {
                Ok(e) => e,
                Err(_) => {
                    return Ok(AcceptOutcome::Fallback {
                        client: stream,
                        initial_bytes: raw_wire,
                    });
                }
            };
            let ek = Ek::from_bytes(&ek_encoded);
            let mut rng = rand::thread_rng();
            let (mlkem_ct, mlkem_ss) = ek
                .encapsulate(&mut rng)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ML-KEM-768 encap failed"))?;

            let mut client_x25519 = [0u8; 32];
            client_x25519.copy_from_slice(&hybrid[1184..1216]);
            let srv_x25519 = StaticSecret::random_from_rng(&mut rng);
            let srv_x25519_pub = PublicKey::from(&srv_x25519);
            let x25519_ss = srv_x25519.diffie_hellman(&PublicKey::from(client_x25519));

            let mut ks = Vec::with_capacity(1088 + 32);
            ks.extend_from_slice(mlkem_ct.as_slice());
            ks.extend_from_slice(srv_x25519_pub.as_bytes());

            let mut ss = Vec::with_capacity(64);
            ss.extend_from_slice(mlkem_ss.as_slice());
            ss.extend_from_slice(x25519_ss.as_bytes());
            (GROUP_X25519_MLKEM768, ks, ss)
        } else if let Some(client_x25519) = ch.x25519_pub {
            let srv_x25519 = StaticSecret::random_from_rng(rand::thread_rng());
            let srv_x25519_pub = PublicKey::from(&srv_x25519);
            let x25519_ss = srv_x25519.diffie_hellman(&PublicKey::from(client_x25519));
            (
                GROUP_X25519,
                srv_x25519_pub.as_bytes().to_vec(),
                x25519_ss.as_bytes().to_vec(),
            )
        } else {
            return Ok(AcceptOutcome::Fallback {
                client: stream,
                initial_bytes: raw_wire,
            });
        };

    let sh_hs = build_server_hello(&ch.session_id, suite, ks_group, &ks_data);

    // TLS 1.3 Key Schedule (RFC 8446 Section 7.1)
    let hlen = suite.hash_len();
    let zeros = vec![0u8; hlen];
    let early_secret = hkdf_extract(suite, &zeros, &zeros);
    let derived_early = hkdf_expand_label(suite, &early_secret, b"derived", &empty_hash(suite), hlen)?;
    let handshake_secret = hkdf_extract(suite, &derived_early, &shared_secret);

    let mut transcript = Transcript::new(suite, &[&ch.ch_hs, &sh_hs]);
    let ch_sh_hash = transcript.current_hash();

    let client_hs_secret = hkdf_expand_label(suite, &handshake_secret, b"c hs traffic", &ch_sh_hash, hlen)?;
    let server_hs_secret = hkdf_expand_label(suite, &handshake_secret, b"s hs traffic", &ch_sh_hash, hlen)?;
    let mut client_hs_keys = TrafficKeys::from_secret(suite, &client_hs_secret)?;
    let mut server_hs_keys = TrafficKeys::from_secret(suite, &server_hs_secret)?;
    let client_finished_key = hkdf_expand_label(suite, &client_hs_secret, b"finished", &[], hlen)?;
    let server_finished_key = hkdf_expand_label(suite, &server_hs_secret, b"finished", &[], hlen)?;

    // Build EncryptedExtensions (echo ALPN h2 if offered)
    let ee_body = if ch.alpn_h2 {
        vec![0x00, 0x09, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']
    } else {
        vec![0x00, 0x00]
    };
    let ee_hs = wrap_hs_msg(HS_ENCRYPTED_EXTENSIONS, &ee_body);
    transcript.update(&ee_hs);

    // Ephemeral Ed25519 leaf cert signed with HMAC-SHA512(auth_key, ed25519_pub) + optional ML-DSA-65
    let ed_sk = SigningKey::generate(&mut rand::thread_rng());
    let ed_pk_bytes = ed_sk.verifying_key().to_bytes();
    let cert_der = build_reality_cert_der(
        &auth_key,
        &ed_pk_bytes,
        &ch.ch_hs,
        &sh_hs,
        config.mldsa65_seed.as_ref(),
    )?;

    let entry_len = 3 + cert_der.len() + 2;
    let mut cert_body = Vec::with_capacity(1 + 3 + entry_len);
    cert_body.push(0x00); // request context length
    cert_body.push(((entry_len >> 16) & 0xff) as u8);
    cert_body.push(((entry_len >> 8) & 0xff) as u8);
    cert_body.push((entry_len & 0xff) as u8);
    cert_body.push(((cert_der.len() >> 16) & 0xff) as u8);
    cert_body.push(((cert_der.len() >> 8) & 0xff) as u8);
    cert_body.push((cert_der.len() & 0xff) as u8);
    cert_body.extend_from_slice(&cert_der);
    cert_body.extend_from_slice(&[0x00, 0x00]); // cert extensions len
    let cert_hs = wrap_hs_msg(HS_CERTIFICATE, &cert_body);
    transcript.update(&cert_hs);

    // CertificateVerify (Ed25519)
    let cert_hash = transcript.current_hash();
    let mut cv_content = Vec::with_capacity(64 + 34 + cert_hash.len());
    cv_content.resize(64, 0x20);
    cv_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    cv_content.extend_from_slice(&cert_hash);
    let cv_sig = ed_sk.sign(&cv_content);
    let mut cv_body = Vec::with_capacity(4 + 64);
    cv_body.extend_from_slice(&SIG_ED25519.to_be_bytes());
    cv_body.extend_from_slice(&64u16.to_be_bytes());
    cv_body.extend_from_slice(&cv_sig.to_bytes());
    let cv_hs = wrap_hs_msg(HS_CERTIFICATE_VERIFY, &cv_body);
    transcript.update(&cv_hs);

    // Server Finished
    let srv_fin_verify = hmac_verify_data(suite, &server_finished_key, &transcript.current_hash())?;
    let fin_hs = wrap_hs_msg(HS_FINISHED, &srv_fin_verify);
    transcript.update(&fin_hs);

    let th_srv_fin = transcript.current_hash();
    let derived_hs = hkdf_expand_label(suite, &handshake_secret, b"derived", &empty_hash(suite), hlen)?;
    let master_secret = hkdf_extract(suite, &derived_hs, &zeros);
    let client_app_secret = hkdf_expand_label(suite, &master_secret, b"c ap traffic", &th_srv_fin, hlen)?;
    let server_app_secret = hkdf_expand_label(suite, &master_secret, b"s ap traffic", &th_srv_fin, hlen)?;
    let client_keys = TrafficKeys::from_secret(suite, &client_app_secret)?;
    let server_keys = TrafficKeys::from_secret(suite, &server_app_secret)?;

    // Coalesce ServerHello + CCS + encrypted(EE + Cert + CV + Fin) into a single write syscall
    let mut flight = Vec::with_capacity(sh_hs.len() + ee_hs.len() + cert_hs.len() + cv_hs.len() + fin_hs.len() + 64);
    flight.push(CONTENT_HANDSHAKE);
    flight.extend_from_slice(&0x0303u16.to_be_bytes());
    flight.extend_from_slice(&(sh_hs.len() as u16).to_be_bytes());
    flight.extend_from_slice(&sh_hs);

    // Middlebox compatibility CCS
    flight.extend_from_slice(&[CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);

    let mut enc_hs = Vec::with_capacity(ee_hs.len() + cert_hs.len() + cv_hs.len() + fin_hs.len());
    enc_hs.extend_from_slice(&ee_hs);
    enc_hs.extend_from_slice(&cert_hs);
    enc_hs.extend_from_slice(&cv_hs);
    enc_hs.extend_from_slice(&fin_hs);
    for chunk in enc_hs.chunks(16384) {
        server_hs_keys.encrypt_record_into(CONTENT_HANDSHAKE, chunk, &mut flight)?;
    }

    tokio::time::timeout(hs_timeout, stream.write_all(&flight))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY server flight write timeout"))??;

    // Read & verify client Finished (skipping optional ChangeCipherSpec)
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + hs_timeout;
    let client_fin_msg = loop {
        while raw_buf.len() < TLS_RECORD_HEADER_LEN {
            let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(remain, stream.read(&mut tmp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client Finished timeout"))??;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before client Finished",
                ));
            }
            raw_buf.extend_from_slice(&tmp[..n]);
        }

        let mut hdr = [0u8; 5];
        hdr.copy_from_slice(&raw_buf[..5]);
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rlen > MAX_TLS_RECORD_BODY {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "client Finished record too large"));
        }
        let total = TLS_RECORD_HEADER_LEN + rlen;
        while raw_buf.len() < total {
            let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(remain, stream.read(&mut tmp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client Finished body timeout"))??;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside client Finished",
                ));
            }
            raw_buf.extend_from_slice(&tmp[..n]);
        }

        let tail = raw_buf.split_off(total);
        let mut body = raw_buf.split_off(TLS_RECORD_HEADER_LEN);
        raw_buf = tail;

        if hdr[0] == CONTENT_CHANGE_CIPHER_SPEC {
            continue;
        }
        if hdr[0] != CONTENT_APPLICATION_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected record type {} waiting for client Finished", hdr[0]),
            ));
        }
        let (inner_type, plain) = client_hs_keys.decrypt_record_in_place(&hdr, &mut body)?;
        if inner_type != CONTENT_HANDSHAKE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected inner type {inner_type} waiting for client Finished"),
            ));
        }
        break plain.to_vec();
    };

    let expected_fin = hmac_verify_data(suite, &client_finished_key, &th_srv_fin)?;
    if client_fin_msg.len() != 4 + expected_fin.len()
        || client_fin_msg[0] != HS_FINISHED
        || !constant_time_eq(&client_fin_msg[4..], &expected_fin)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "client Finished verification failed",
        ));
    }

    Ok(AcceptOutcome::Authenticated(ServerRealityStream {
        stream,
        raw_buf,
        client_keys,
        server_keys,
    }))
}

pub fn encode_proxy_protocol_v1(peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let line = match (peer, local) {
        (SocketAddr::V4(p), SocketAddr::V4(l)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            p.ip(),
            l.ip(),
            p.port(),
            l.port()
        ),
        (SocketAddr::V6(p), SocketAddr::V6(l)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            p.ip(),
            l.ip(),
            p.port(),
            l.port()
        ),
        _ => "PROXY UNKNOWN\r\n".to_string(),
    };
    line.into_bytes()
}

pub fn encode_proxy_protocol_v2(peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    const SIG: [u8; 12] = [
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
    ];
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&SIG);
    out.push(0x21); // v2 + PROXY
    match (peer, local) {
        (SocketAddr::V4(p), SocketAddr::V4(l)) => {
            out.push(0x11); // AF_INET + STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&p.ip().octets());
            out.extend_from_slice(&l.ip().octets());
            out.extend_from_slice(&p.port().to_be_bytes());
            out.extend_from_slice(&l.port().to_be_bytes());
        }
        (SocketAddr::V6(p), SocketAddr::V6(l)) => {
            out.push(0x21); // AF_INET6 + STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&p.ip().octets());
            out.extend_from_slice(&l.ip().octets());
            out.extend_from_slice(&p.port().to_be_bytes());
            out.extend_from_slice(&l.port().to_be_bytes());
        }
        _ => {
            out.push(0x00); // UNSPEC
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    out
}

pub async fn relay_fallback(
    client: TcpStream,
    initial_bytes: Vec<u8>,
    dest: &str,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    xver: u8,
    idle_timeout: Duration,
) -> io::Result<()> {
    let mut target = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(dest))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fallback connect timeout"))??;
    let _ = target.set_nodelay(true);
    let _ = client.set_nodelay(true);

    if xver == 1 {
        let pp = encode_proxy_protocol_v1(peer_addr, local_addr);
        target.write_all(&pp).await?;
    } else if xver == 2 {
        let pp = encode_proxy_protocol_v2(peer_addr, local_addr);
        target.write_all(&pp).await?;
    }
    if !initial_bytes.is_empty() {
        target.write_all(&initial_bytes).await?;
    }

    let (mut cr, mut cw) = client.into_split();
    let (mut tr, mut tw) = target.into_split();

    let c2t = async move {
        let mut buf = vec![0u8; 32768];
        loop {
            let n = match tokio::time::timeout(idle_timeout, cr.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => break,
            };
            if n == 0 {
                break;
            }
            if tw.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = tw.shutdown().await;
    };

    let t2c = async move {
        let mut buf = vec![0u8; 32768];
        loop {
            let n = match tokio::time::timeout(idle_timeout, tr.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => break,
            };
            if n == 0 {
                break;
            }
            if cw.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = cw.shutdown().await;
    };

    tokio::select! {
        _ = c2t => {}
        _ = t2c => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_cache_rejects_duplicate_within_ttl() {
        let cache = ReplayCache::new();
        let tok = [0x5au8; 16];
        assert!(cache.check_and_insert(tok, 1000, 120));
        assert!(!cache.check_and_insert(tok, 1050, 120));
        assert!(cache.check_and_insert(tok, 1200, 120));
    }

    #[test]
    fn proxy_protocol_v1_and_v2_encoding() {
        let peer: SocketAddr = "198.51.100.7:54321".parse().unwrap();
        let local: SocketAddr = "203.0.113.10:443".parse().unwrap();
        assert_eq!(
            encode_proxy_protocol_v1(peer, local),
            b"PROXY TCP4 198.51.100.7 203.0.113.10 54321 443\r\n"
        );
        let v2 = encode_proxy_protocol_v2(peer, local);
        assert_eq!(v2.len(), 28);
        assert_eq!(v2[12], 0x21);
        assert_eq!(v2[13], 0x11);
        assert_eq!(&v2[14..16], &12u16.to_be_bytes());
        assert_eq!(&v2[16..20], &[198, 51, 100, 7]);
        assert_eq!(&v2[20..24], &[203, 0, 113, 10]);
        assert_eq!(&v2[24..26], &54321u16.to_be_bytes());
        assert_eq!(&v2[26..28], &443u16.to_be_bytes());
    }

    #[test]
    fn dynamic_utctime_and_cert_build() {
        // 2026-12-31 00:00:00 UTC = 1798675200
        assert_eq!(&format_utctime(1798675200), b"261231000000Z");
        let auth = [0x11u8; 32];
        let ed = [0x22u8; 32];
        let cert = build_reality_cert_der(&auth, &ed, b"ch", b"sh", None).unwrap();
        assert_eq!(cert[0], 0x30);
        assert!(cert.len() > 100);
    }
}
