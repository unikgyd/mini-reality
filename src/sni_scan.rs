use crate::tls_crypto::{
    empty_hash, hkdf_expand_label, hkdf_extract, CipherSuite, TrafficKeys, Transcript,
    CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE, GROUP_X25519,
    HS_CERTIFICATE, HS_CLIENT_HELLO, HS_ENCRYPTED_EXTENSIONS, HS_SERVER_HELLO,
    TLS_RECORD_HEADER_LEN,
};
use rand::RngCore;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use x25519_dalek::{PublicKey, StaticSecret};

const BLACKLIST: &[&str] = &[
    "google",
    "gstatic",
    "googleapis",
    "amazon",
    "aws",
    "cloudfront",
    "microsoft",
    "azure",
    "apple",
    "icloud",
    "cloudflare",
    "akamai",
    "fastly",
    "qq",
    "weixin",
    "alibaba",
    "aliyun",
];

const SCAN_CONCURRENCY: usize = 16;
const PROBE_TIMEOUT_MS: u64 = 900;

#[derive(Debug, Clone)]
pub struct SniCandidate {
    pub ip: Ipv4Addr,
    pub domain: String,
    pub rtt_ms: u64,
}

pub fn is_blacklisted_domain(domain: &str) -> bool {
    let lower = domain.trim().trim_start_matches("*.").to_ascii_lowercase();
    if lower.is_empty()
        || !lower.contains('.')
        || lower.parse::<IpAddr>().is_ok()
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
        || lower.ends_with(".localhost")
    {
        return true;
    }
    BLACKLIST.iter().any(|kw| lower.contains(kw))
}

pub async fn detect_public_ipv4() -> Result<Ipv4Addr, String> {
    let endpoints = [
        ("1.0.0.1:80", "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.0.0.1\r\nConnection: close\r\n\r\n"),
        ("api.ipify.org:80", "GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n"),
        ("ip.sb:80", "GET / HTTP/1.1\r\nHost: ip.sb\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n"),
    ];
    for (addr, req) in endpoints {
        let Ok(Ok(mut stream)) =
            tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr)).await
        else {
            continue;
        };
        if stream.write_all(req.as_bytes()).await.is_err() {
            continue;
        }
        let mut buf = vec![0u8; 1024];
        let mut total = 0;
        while total < buf.len() {
            match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf[total..])).await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => total += n,
                _ => break,
            }
        }
        let text = String::from_utf8_lossy(&buf[..total]);
        let body = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .map(|(_, b)| b)
            .unwrap_or(&text);
        for line in body.lines() {
            let trimmed = line.trim();
            if let Some(ip_str) = trimmed.strip_prefix("ip=") {
                if let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() {
                    return Ok(ip);
                }
            } else if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
                return Ok(ip);
            }
        }
    }
    Err("failed to auto-detect public IPv4 (pass --public-ip <ip>)".to_string())
}

fn build_probe_client_hello() -> (Vec<u8>, Vec<u8>, StaticSecret) {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let priv_key = StaticSecret::random_from_rng(&mut rng);
    let pub_key = PublicKey::from(&priv_key);

    let mut exts = Vec::with_capacity(128);
    // supported_groups: x25519
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    // signature_algorithms
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x08, 0x07,
    ]);
    // ALPN: h2, http/1.1
    exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/',
        b'1', b'.', b'1',
    ]);
    // supported_versions: TLS 1.3
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    // key_share: x25519
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(pub_key.as_bytes());
    // psk_key_exchange_modes
    exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);

    let suites = [0x1301u16, 0x1302, 0x1303];
    let body_len = 2 + 32 + 1 + 2 + suites.len() * 2 + 2 + 2 + exts.len();
    let mut ch_hs = Vec::with_capacity(4 + body_len);
    ch_hs.push(HS_CLIENT_HELLO);
    ch_hs.push(((body_len >> 16) & 0xff) as u8);
    ch_hs.push(((body_len >> 8) & 0xff) as u8);
    ch_hs.push((body_len & 0xff) as u8);
    ch_hs.extend_from_slice(&0x0303u16.to_be_bytes());
    ch_hs.extend_from_slice(&random);
    ch_hs.push(0); // no session id
    ch_hs.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        ch_hs.extend_from_slice(&s.to_be_bytes());
    }
    ch_hs.extend_from_slice(&[0x01, 0x00]);
    ch_hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_hs.extend_from_slice(&exts);

    let mut rec = Vec::with_capacity(5 + ch_hs.len());
    rec.push(CONTENT_HANDSHAKE);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(ch_hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&ch_hs);
    (rec, ch_hs, priv_key)
}

fn der_tlv<'a>(data: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let fl = data[1];
    let (len, hdr) = if fl & 0x80 == 0 {
        (fl as usize, 2usize)
    } else {
        let nb = (fl & 0x7f) as usize;
        if nb == 0 || nb > 4 || 2 + nb > data.len() {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + nb] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + nb)
    };
    if hdr + len > data.len() {
        return None;
    }
    Some((tag, &data[hdr..hdr + len], &data[hdr + len..]))
}

fn parse_asn1_time_epoch(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let (year, rest) = if tag == 0x17 && s.len() >= 13 {
        let yy: i64 = s[0..2].parse().ok()?;
        let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (y, &s[2..])
    } else if tag == 0x18 && s.len() >= 15 {
        let y: i64 = s[0..4].parse().ok()?;
        (y, &s[4..])
    } else {
        return None;
    };
    let month: i64 = rest[0..2].parse().ok()?;
    let day: i64 = rest[2..4].parse().ok()?;
    let hour: i64 = rest[4..6].parse().ok()?;
    let min: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant's days_from_civil algorithm
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

fn extract_domains_and_check_validity(cert_der: &[u8]) -> Option<Vec<String>> {
    let (tag, root, _) = der_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs, _) = der_tlv(root)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut p = tbs;
    let (t, _, next) = der_tlv(p)?;
    if t == 0xa0 {
        p = next;
    }
    // skip serialNumber, signature, issuer
    for _ in 0..3 {
        let (_, _, n) = der_tlv(p)?;
        p = n;
    }
    // validity
    let (vt, val_seq, after_val) = der_tlv(p)?;
    if vt != 0x30 {
        return None;
    }
    let (nb_t, nb_v, na_rest) = der_tlv(val_seq)?;
    let (na_t, na_v, _) = der_tlv(na_rest)?;
    let nb = parse_asn1_time_epoch(nb_t, nb_v)?;
    let na = parse_asn1_time_epoch(na_t, na_v)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    if now < nb || now > na {
        return None;
    }

    // subject
    let (subj_t, subj_seq, after_subj) = der_tlv(after_val)?;
    let mut domains = Vec::new();
    if subj_t == 0x30 {
        let mut sp = subj_seq;
        while let Some((_, rdn, n)) = der_tlv(sp) {
            sp = n;
            let mut rp = rdn;
            while let Some((_, atv, rn)) = der_tlv(rp) {
                rp = rn;
                if let Some((oid_t, oid, rest)) = der_tlv(atv) {
                    if oid_t == 0x06 && oid == [0x55, 0x04, 0x03] {
                        if let Some((_, val, _)) = der_tlv(rest) {
                            if let Ok(cn) = std::str::from_utf8(val) {
                                domains.push(cn.trim().to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    // skip SPKI and look for [3] EXPLICIT extensions -> SAN (OID 2.5.29.17 = 55 1d 11)
    let (_, _, mut tail) = der_tlv(after_subj)?;
    while let Some((tt, tv, tn)) = der_tlv(tail) {
        tail = tn;
        if tt == 0xa3 {
            if let Some((_, exts_seq, _)) = der_tlv(tv) {
                let mut ep = exts_seq;
                while let Some((_, ext, en)) = der_tlv(ep) {
                    ep = en;
                    if let Some((oid_t, oid, rest)) = der_tlv(ext) {
                        if oid_t == 0x06 && oid == [0x55, 0x1d, 0x11] {
                            let (mut nt, mut nv, after_n) = der_tlv(rest)?;
                            if nt == 0x01 {
                                let (ot, ov, _) = der_tlv(after_n)?;
                                nt = ot;
                                nv = ov;
                            }
                            if nt == 0x04 {
                                if let Some((_, san_seq, _)) = der_tlv(nv) {
                                    let mut sanp = san_seq;
                                    while let Some((gt, gv, gn)) = der_tlv(sanp) {
                                        sanp = gn;
                                        if gt == 0x82 {
                                            if let Ok(d) = std::str::from_utf8(gv) {
                                                domains.push(d.trim().to_string());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            break;
        }
    }

    if domains.is_empty() {
        None
    } else {
        Some(domains)
    }
}

async fn read_rec(stream: &mut TcpStream, raw: &mut Vec<u8>) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut tmp = [0u8; 4096];
    while raw.len() < TLS_RECORD_HEADER_LEN {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let mut hdr = [0u8; 5];
    hdr.copy_from_slice(&raw[..5]);
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18432 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
    }
    let total = TLS_RECORD_HEADER_LEN + len;
    while raw.len() < total {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let tail = raw.split_off(total);
    let body = raw.split_off(TLS_RECORD_HEADER_LEN);
    *raw = tail;
    Ok((hdr, body))
}

async fn probe_ip(ip: Ipv4Addr, timeout: Duration) -> Option<SniCandidate> {
    let started = Instant::now();
    let addr = SocketAddr::new(IpAddr::V4(ip), 443);
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);

    let (ch_rec, ch_hs, priv_key) = build_probe_client_hello();
    tokio::time::timeout(timeout, stream.write_all(&ch_rec))
        .await
        .ok()?
        .ok()?;

    let mut raw = Vec::with_capacity(4096);
    let mut hs_buf = Vec::with_capacity(4096);
    let deadline = started + timeout;

    // Read ServerHello
    let sh_hs = loop {
        if hs_buf.len() >= 4 {
            let mlen = ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf.len() >= 4 + mlen {
                let tail = hs_buf.split_off(4 + mlen);
                let m = std::mem::replace(&mut hs_buf, tail);
                break m;
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        let (hdr, body) = tokio::time::timeout(rem, read_rec(&mut stream, &mut raw))
            .await
            .ok()?
            .ok()?;
        if hdr[0] == CONTENT_HANDSHAKE {
            hs_buf.extend_from_slice(&body);
        } else if hdr[0] == CONTENT_CHANGE_CIPHER_SPEC {
            continue;
        } else {
            return None;
        }
    };
    if sh_hs[0] != HS_SERVER_HELLO || sh_hs.len() < 40 {
        return None;
    }

    let mut pos = 38;
    let sid_len = sh_hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 5 > sh_hs.len() {
        return None;
    }
    let cs_val = u16::from_be_bytes([sh_hs[pos], sh_hs[pos + 1]]);
    let suite = CipherSuite::from_u16(cs_val)?;
    pos += 3;
    let ext_len = u16::from_be_bytes([sh_hs[pos], sh_hs[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + ext_len).min(sh_hs.len());
    let mut is_tls13 = false;
    let mut srv_pub = None;
    while pos + 4 <= end {
        let id = u16::from_be_bytes([sh_hs[pos], sh_hs[pos + 1]]);
        let len = u16::from_be_bytes([sh_hs[pos + 2], sh_hs[pos + 3]]) as usize;
        pos += 4;
        if pos + len > end {
            return None;
        }
        let body = &sh_hs[pos..pos + len];
        pos += len;
        if id == 0x002b && body == [0x03, 0x04] {
            is_tls13 = true;
        } else if id == 0x0033 && body.len() == 36 {
            let g = u16::from_be_bytes([body[0], body[1]]);
            if g == GROUP_X25519 && u16::from_be_bytes([body[2], body[3]]) == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&body[4..36]);
                srv_pub = Some(arr);
            }
        }
    }
    if !is_tls13 {
        return None;
    }
    let srv_pub = srv_pub?;
    let rtt_ms = started.elapsed().as_millis() as u64;

    // Derive server handshake traffic keys to decrypt EncryptedExtensions + Certificate
    let shared = priv_key.diffie_hellman(&PublicKey::from(srv_pub));
    let hlen = suite.hash_len();
    let zeros = vec![0u8; hlen];
    let early = hkdf_extract(suite, &zeros, &zeros);
    let derived = hkdf_expand_label(suite, &early, b"derived", &empty_hash(suite), hlen).ok()?;
    let hs_secret = hkdf_extract(suite, &derived, shared.as_bytes());
    let transcript = Transcript::new(suite, &[&ch_hs, &sh_hs]);
    let s_hs_sec =
        hkdf_expand_label(suite, &hs_secret, b"s hs traffic", &transcript.current_hash(), hlen).ok()?;
    let mut s_hs_keys = TrafficKeys::from_secret(suite, &s_hs_sec).ok()?;

    let mut has_h2 = false;
    let mut cert_der: Option<Vec<u8>> = None;

    for _ in 0..8 {
        if has_h2 && cert_der.is_some() {
            break;
        }
        while hs_buf.len() < 4 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return None;
            }
            let (hdr, body) = tokio::time::timeout(rem, read_rec(&mut stream, &mut raw))
                .await
                .ok()?
                .ok()?;
            if hdr[0] == CONTENT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if hdr[0] != CONTENT_APPLICATION_DATA {
                return None;
            }
            let (it, plain) = s_hs_keys.decrypt_record(&hdr, &body).ok()?;
            if it == CONTENT_HANDSHAKE {
                hs_buf.extend_from_slice(&plain);
            } else {
                return None;
            }
        }
        let mtype = hs_buf[0];
        let mlen = ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
        while hs_buf.len() < 4 + mlen {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return None;
            }
            let (hdr, body) = tokio::time::timeout(rem, read_rec(&mut stream, &mut raw))
                .await
                .ok()?
                .ok()?;
            if hdr[0] == CONTENT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if hdr[0] != CONTENT_APPLICATION_DATA {
                return None;
            }
            let (it, plain) = s_hs_keys.decrypt_record(&hdr, &body).ok()?;
            if it == CONTENT_HANDSHAKE {
                hs_buf.extend_from_slice(&plain);
            } else {
                return None;
            }
        }
        let tail = hs_buf.split_off(4 + mlen);
        let msg = std::mem::replace(&mut hs_buf, tail);

        if mtype == HS_ENCRYPTED_EXTENSIONS && msg.len() >= 6 {
            let elen = u16::from_be_bytes([msg[4], msg[5]]) as usize;
            let mut ep = 6;
            let eend = (6 + elen).min(msg.len());
            while ep + 4 <= eend {
                let eid = u16::from_be_bytes([msg[ep], msg[ep + 1]]);
                let blen = u16::from_be_bytes([msg[ep + 2], msg[ep + 3]]) as usize;
                ep += 4;
                if ep + blen > eend {
                    break;
                }
                if eid == 0x0010 && msg[ep..ep + blen].windows(3).any(|w| w == [0x02, b'h', b'2']) {
                    has_h2 = true;
                }
                ep += blen;
            }
        } else if mtype == HS_CERTIFICATE && msg.len() >= 11 {
            let mut cp = 4;
            let ctx_len = msg[cp] as usize;
            cp += 1 + ctx_len + 3;
            if cp + 3 <= msg.len() {
                let clen = ((msg[cp] as usize) << 16)
                    | ((msg[cp + 1] as usize) << 8)
                    | (msg[cp + 2] as usize);
                cp += 3;
                if clen > 0 && cp + clen <= msg.len() {
                    cert_der = Some(msg[cp..cp + clen].to_vec());
                }
            }
        } else if mtype != HS_ENCRYPTED_EXTENSIONS {
            break;
        }
    }

    if !has_h2 {
        return None;
    }
    let domains = extract_domains_and_check_validity(&cert_der?)?;
    // Prefer a clean non-wildcard domain, otherwise strip "*." from wildcard only if unambiguous
    let chosen = domains.into_iter().find(|d| !d.starts_with("*.") && !is_blacklisted_domain(d))?;
    Some(SniCandidate {
        ip,
        domain: chosen,
        rtt_ms,
    })
}

pub async fn scan_subnet_best_sni(public_ip: Ipv4Addr) -> Option<SniCandidate> {
    let octets = public_ip.octets();
    let sem = Arc::new(Semaphore::new(SCAN_CONCURRENCY));
    let timeout = Duration::from_millis(PROBE_TIMEOUT_MS);
    let mut handles = Vec::with_capacity(253);

    for last in 1..=254u8 {
        if last == octets[3] {
            continue;
        }
        let target_ip = Ipv4Addr::new(octets[0], octets[1], octets[2], last);
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            probe_ip(target_ip, timeout).await
        }));
    }

    let mut found = Vec::new();
    for h in handles {
        if let Ok(Some(c)) = h.await {
            found.push(c);
        }
    }
    found.sort_by_key(|c| c.rtt_ms);
    found.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blacklist_filters_big_tech_and_invalid() {
        assert!(is_blacklisted_domain("dl.google.com"));
        assert!(is_blacklisted_domain("www.CLOUDFLARE.com"));
        assert!(is_blacklisted_domain("aws.amazon.com"));
        assert!(is_blacklisted_domain("a.internal"));
        assert!(is_blacklisted_domain("1.2.3.4"));
        assert!(!is_blacklisted_domain("example-lowprofile-site.com"));
        assert!(!is_blacklisted_domain("blog.myhost.org"));
    }
}
