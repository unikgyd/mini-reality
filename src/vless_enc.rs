use crate::blake3_raw;
use crate::config::decode_b64_flexible;
use crate::reality::{ServerRealityReader, ServerRealityStream, ServerRealityWriter};
use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, B32};
use rand::{Rng, RngCore};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
const MAX_NONCE: [u8; 12] = [0xff; 12];
const MAX_TICKET_CACHE_SOFT: usize = 4096;
const MAX_TICKET_CACHE_HARD: usize = 8192;

#[derive(Debug, Clone)]
pub struct VlessDecConfig {
    pub keys: Vec<Vec<u8>>,
    pub xor_mode: u8,
    pub ticket_ttl_secs: u16,
    #[allow(dead_code)]
    pub padding: String,
}

fn parse_ttl_or_rtt(seg: &str) -> Result<u16, String> {
    match seg {
        "0rtt" => Ok(600),
        "1rtt" => Ok(0),
        other => {
            let num_str = other.strip_suffix('s').unwrap_or(other);
            let secs: u64 = num_str.parse().map_err(|_| {
                format!("unsupported VLESS decryption rtt/ttl '{other}': expected '0rtt', '1rtt', or seconds (e.g. '600s')")
            })?;
            Ok(secs.min(u16::MAX as u64) as u16)
        }
    }
}

/// Parse Xray-compatible server VLESS PQ decryption string:
/// `mlkem768x25519plus.<native|xorpub|random>.<ttl_or_rtt>.[<padding>.]<key1>[.<key2>...]`
pub fn parse_vless_decryption(raw: &str) -> Result<VlessDecConfig, String> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(format!("unsupported VLESS decryption '{raw}'"));
    }

    let xor_mode = match parts[1] {
        "native" => 0u8,
        "xorpub" => 1u8,
        "random" => 2u8,
        other => {
            return Err(format!(
                "unsupported VLESS decryption mode '{other}' in '{raw}'"
            ));
        }
    };

    let ticket_ttl_secs = parse_ttl_or_rtt(parts[2])?;

    let mut key_start_idx = None;
    for (i, seg) in parts.iter().enumerate().skip(3) {
        if seg.len() >= 20 {
            key_start_idx = Some(i);
            break;
        }
    }
    let key_idx = key_start_idx
        .ok_or_else(|| format!("missing key segment in VLESS decryption '{raw}'"))?;

    let padding = if key_idx > 3 {
        parts[3..key_idx].join(".")
    } else {
        String::new()
    };

    let mut keys = Vec::with_capacity(parts.len() - key_idx);
    for seg in &parts[key_idx..] {
        let decoded = decode_b64_flexible(seg)
            .map_err(|e| format!("invalid VLESS decryption key segment: {e}"))?;
        if decoded.len() != 32 && decoded.len() != 64 {
            return Err(format!(
                "invalid VLESS decryption key segment length {}: expected 32 (X25519) or 64 (ML-KEM-768 seed)",
                decoded.len()
            ));
        }
        keys.push(decoded);
    }

    Ok(VlessDecConfig {
        keys,
        xor_mode,
        ticket_ttl_secs,
        padding,
    })
}

/// Derive matching client `encryption=` parameter string from server `decryption=` string.
pub fn derive_client_encryption_from_decryption(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok("none".to_string());
    }
    let cfg = parse_vless_decryption(trimmed)?;
    let mode_str = match cfg.xor_mode {
        0 => "native",
        1 => "xorpub",
        2 => "random",
        _ => unreachable!(),
    };
    let rtt_str = if cfg.ticket_ttl_secs > 0 {
        "0rtt"
    } else {
        "1rtt"
    };

    let mut out = format!("mlkem768x25519plus.{mode_str}.{rtt_str}");
    for k in &cfg.keys {
        let pub_b64 = if k.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(k);
            let sk = StaticSecret::from(arr);
            let pk = PublicKey::from(&sk);
            URL_SAFE_NO_PAD.encode(pk.as_bytes())
        } else if k.len() == 64 {
            let d = B32::try_from(&k[..32]).map_err(|_| "invalid ML-KEM seed d".to_string())?;
            let z = B32::try_from(&k[32..64]).map_err(|_| "invalid ML-KEM seed z".to_string())?;
            let (_dk, ek) = MlKem768::generate_deterministic(&d, &z);
            URL_SAFE_NO_PAD.encode(ek.as_bytes().as_slice())
        } else {
            return Err(format!("unexpected key length {}", k.len()));
        };
        out.push('.');
        out.push_str(&pub_b64);
    }
    Ok(out)
}

/// Generate a fresh `(decryption, encryption)` pair for X25519 or ML-KEM-768 VLESS Encryption.
pub fn generate_vless_enc_pair(mode: &str, use_mlkem: bool, ticket_ttl_secs: u16) -> (String, String) {
    let mut rng = rand::thread_rng();
    let mode_norm = match mode {
        "native" | "xorpub" | "random" => mode,
        _ => "native",
    };
    let ttl_part = if ticket_ttl_secs > 0 {
        format!("{ticket_ttl_secs}s")
    } else {
        "0s".to_string()
    };
    let priv_b64 = if use_mlkem {
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed);
        URL_SAFE_NO_PAD.encode(seed)
    } else {
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        URL_SAFE_NO_PAD.encode(secret)
    };
    let dec = format!("mlkem768x25519plus.{mode_norm}.{ttl_part}.{priv_b64}");
    let enc = derive_client_encryption_from_decryption(&dec)
        .expect("newly generated decryption pair must derive valid encryption");
    (dec, enc)
}

enum NfsServerKey {
    X25519 {
        priv_key: StaticSecret,
        pub_bytes: Vec<u8>,
    },
    MlKem768 {
        dk: Box<<MlKem768 as KemCore>::DecapsulationKey>,
        pub_bytes: Vec<u8>,
    },
}

pub struct VlessEncServer {
    keys: Vec<NfsServerKey>,
    has_x25519: bool,
    has_mlkem: bool,
    xor_mode: u8,
    ticket_ttl_secs: u16,
    tickets: Mutex<HashMap<[u8; 16], (Instant, Vec<u8>)>>,
}

impl VlessEncServer {
    pub fn from_config(cfg: &VlessDecConfig) -> io::Result<Self> {
        if cfg.keys.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty VLESS decryption keys",
            ));
        }

        let mut keys = Vec::with_capacity(cfg.keys.len());
        let mut has_x25519 = false;
        let mut has_mlkem = false;

        for k in &cfg.keys {
            if k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(k);
                let priv_key = StaticSecret::from(arr);
                let pub_bytes = PublicKey::from(&priv_key).as_bytes().to_vec();
                keys.push(NfsServerKey::X25519 {
                    priv_key,
                    pub_bytes,
                });
                has_x25519 = true;
            } else if k.len() == 64 {
                let d = B32::try_from(&k[..32]).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid ML-KEM seed d")
                })?;
                let z = B32::try_from(&k[32..64]).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid ML-KEM seed z")
                })?;
                let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
                let pub_bytes = ek.as_bytes().as_slice().to_vec();
                keys.push(NfsServerKey::MlKem768 {
                    dk: Box::new(dk),
                    pub_bytes,
                });
                has_mlkem = true;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unexpected VLESS decryption key length {}", k.len()),
                ));
            }
        }

        Ok(Self {
            keys,
            has_x25519,
            has_mlkem,
            xor_mode: cfg.xor_mode,
            ticket_ttl_secs: cfg.ticket_ttl_secs,
            tickets: Mutex::new(HashMap::new()),
        })
    }

    fn store_ticket(&self, ticket: [u8; 16], pfs_key: Vec<u8>) {
        if self.ticket_ttl_secs == 0 {
            return;
        }
        let now = Instant::now();
        let expire = now + Duration::from_secs(self.ticket_ttl_secs as u64);
        let mut map = self.tickets.lock().unwrap();
        if map.len() >= MAX_TICKET_CACHE_SOFT {
            map.retain(|_, (exp, _)| *exp > now);
        }
        if map.len() >= MAX_TICKET_CACHE_HARD {
            return;
        }
        map.insert(ticket, (expire, pfs_key));
    }

    fn lookup_ticket(&self, ticket: &[u8; 16]) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut map = self.tickets.lock().unwrap();
        if let Some((exp, pfs_key)) = map.get(ticket) {
            if *exp > now {
                return Some(pfs_key.clone());
            }
            map.remove(ticket);
        }
        None
    }
}

fn new_ctr(key: &[u8], iv: &[u8]) -> Aes256Ctr {
    let derived = blake3_raw::derive_key_raw(b"VLESS", key);
    Aes256Ctr::new_from_slices(&derived, iv).expect("32B key and 16B iv")
}

struct VlessAead {
    cipher: Aes256Gcm,
    nonce: [u8; 12],
}

impl VlessAead {
    fn new(ctx: &[u8], key: &[u8]) -> Self {
        let derived = blake3_raw::derive_key_raw(ctx, key);
        let cipher = Aes256Gcm::new_from_slice(&derived).expect("32B key");
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for i in (0..12).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
        self.nonce
    }

    fn is_max_nonce(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    fn seal(
        &mut self,
        explicit_nonce: Option<&[u8; 12]>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> io::Result<Vec<u8>> {
        let n = match explicit_nonce {
            Some(x) => *x,
            None => self.next_nonce(),
        };
        self.cipher
            .encrypt(
                Nonce::from_slice(&n),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("VLESS AEAD seal failed: {e:?}"),
                )
            })
    }

    fn open(
        &mut self,
        explicit_nonce: Option<&[u8; 12]>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> io::Result<Vec<u8>> {
        let n = match explicit_nonce {
            Some(x) => *x,
            None => self.next_nonce(),
        };
        self.cipher
            .decrypt(
                Nonce::from_slice(&n),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("VLESS AEAD open failed: {e:?}"),
                )
            })
    }
}

fn decode_header(h: &[u8; 5]) -> io::Result<usize> {
    let l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 || l < 17 || l > 16640 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid VLESS encryption header: {h:?}"),
        ));
    }
    Ok(l)
}

fn encode_header(h: &mut [u8], l: usize) {
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = (l >> 8) as u8;
    h[4] = l as u8;
}

struct XorWriteState {
    ctr: Aes256Ctr,
    skip: usize,
    header_buf: Vec<u8>,
}

impl XorWriteState {
    fn new(united_key: &[u8], iv: &[u8], skip: usize) -> Self {
        Self {
            ctr: new_ctr(united_key, iv),
            skip,
            header_buf: Vec::with_capacity(5),
        }
    }

    fn transform(&mut self, data: &mut [u8]) {
        let mut idx = 0usize;
        while idx < data.len() {
            if data.len() - idx <= self.skip {
                self.skip -= data.len() - idx;
                break;
            }
            idx += self.skip;
            self.skip = 0;
            let need = 5 - self.header_buf.len();
            if data.len() - idx < need {
                self.header_buf.extend_from_slice(&data[idx..]);
                self.ctr.apply_keystream(&mut data[idx..]);
                break;
            }
            let mut h = [0u8; 5];
            let pre = self.header_buf.len();
            h[..pre].copy_from_slice(&self.header_buf);
            h[pre..5].copy_from_slice(&data[idx..idx + need]);
            self.skip = decode_header(&h).unwrap_or(0);
            self.header_buf.clear();
            self.ctr.apply_keystream(&mut data[idx..idx + need]);
            idx += need;
        }
    }
}

struct XorReadState {
    ctr: Aes256Ctr,
    skip: usize,
    header_buf: Vec<u8>,
}

impl XorReadState {
    fn new(united_key: &[u8], peer_iv: &[u8], skip: usize) -> Self {
        Self {
            ctr: new_ctr(united_key, peer_iv),
            skip,
            header_buf: Vec::with_capacity(5),
        }
    }

    fn transform(&mut self, data: &mut [u8]) {
        let mut idx = 0usize;
        while idx < data.len() {
            if data.len() - idx <= self.skip {
                self.skip -= data.len() - idx;
                break;
            }
            idx += self.skip;
            self.skip = 0;
            let need = 5 - self.header_buf.len();
            if data.len() - idx < need {
                self.ctr.apply_keystream(&mut data[idx..]);
                self.header_buf.extend_from_slice(&data[idx..]);
                break;
            }
            self.ctr.apply_keystream(&mut data[idx..idx + need]);
            let mut h = [0u8; 5];
            let pre = self.header_buf.len();
            h[..pre].copy_from_slice(&self.header_buf);
            h[pre..5].copy_from_slice(&data[idx..idx + need]);
            self.skip = decode_header(&h).unwrap_or(0);
            self.header_buf.clear();
            idx += need;
        }
    }
}

struct BufferedServerReader {
    inner: ServerRealityReader,
    buf: Vec<u8>,
    xor: Option<XorReadState>,
}

impl BufferedServerReader {
    async fn read_exact(&mut self, len: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() < len {
            let mut chunk = self.inner.read_record_bytes().await?;
            if chunk.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside VLESS encryption stream",
                ));
            }
            if let Some(xor) = self.xor.as_mut() {
                xor.transform(&mut chunk);
            }
            self.buf.extend_from_slice(&chunk);
        }
        let tail = self.buf.split_off(len);
        Ok(std::mem::replace(&mut self.buf, tail))
    }

    async fn read_exact_or_eof(&mut self, len: usize) -> io::Result<Option<Vec<u8>>> {
        while self.buf.len() < len {
            let mut chunk = self.inner.read_record_bytes().await?;
            if chunk.is_empty() {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated VLESS encryption record",
                ));
            }
            if let Some(xor) = self.xor.as_mut() {
                xor.transform(&mut chunk);
            }
            self.buf.extend_from_slice(&chunk);
        }
        let tail = self.buf.split_off(len);
        Ok(Some(std::mem::replace(&mut self.buf, tail)))
    }
}

pub struct ServerVlessEncStream {
    reader: ServerVlessEncReader,
    writer: ServerVlessEncWriter,
}

pub struct ServerVlessEncReader {
    united_key: Vec<u8>,
    inner: BufferedServerReader,
    peer_aead: VlessAead,
    direct_copy: bool,
}

pub struct ServerVlessEncWriter {
    united_key: Vec<u8>,
    inner: ServerRealityWriter,
    write_aead: VlessAead,
    pre_write: Option<Vec<u8>>,
    xor: Option<XorWriteState>,
    direct_copy: bool,
}

fn try_match_x25519(
    keys: &[NfsServerKey],
    xor_mode: u8,
    iv: &[u8; 16],
    raw_pub: &[u8],
    enc_len: &[u8],
) -> Option<(Vec<u8>, VlessAead, u16)> {
    for k in keys {
        let NfsServerKey::X25519 {
            priv_key,
            pub_bytes,
        } = k
        else {
            continue;
        };
        let mut client_pub = [0u8; 32];
        client_pub.copy_from_slice(&raw_pub[..32]);
        if xor_mode > 0 {
            let mut ctr = new_ctr(pub_bytes, iv);
            ctr.apply_keystream(&mut client_pub);
        }
        let nfs_key = priv_key
            .diffie_hellman(&PublicKey::from(client_pub))
            .as_bytes()
            .to_vec();
        let mut aead = VlessAead::new(iv, &nfs_key);
        if let Ok(len_bytes) = aead.open(None, enc_len, &[]) {
            if len_bytes.len() == 2 {
                let l = u16::from_be_bytes([len_bytes[0], len_bytes[1]]);
                if l == 32 || l == 1232 {
                    return Some((nfs_key, aead, l));
                }
            }
        }
    }
    None
}

fn try_match_mlkem(
    keys: &[NfsServerKey],
    xor_mode: u8,
    iv: &[u8; 16],
    raw_ct: &[u8],
    enc_len: &[u8],
) -> Option<(Vec<u8>, VlessAead, u16)> {
    for k in keys {
        let NfsServerKey::MlKem768 { dk, pub_bytes } = k else {
            continue;
        };
        let mut ct_bytes = raw_ct[..1088].to_vec();
        if xor_mode > 0 {
            let mut ctr = new_ctr(pub_bytes, iv);
            ctr.apply_keystream(&mut ct_bytes);
        }
        let Ok(ct) = Ciphertext::<MlKem768>::try_from(ct_bytes.as_slice()) else {
            continue;
        };
        let Ok(ss) = dk.decapsulate(&ct) else {
            continue;
        };
        let nfs_key = ss.as_slice().to_vec();
        let mut aead = VlessAead::new(iv, &nfs_key);
        if let Ok(len_bytes) = aead.open(None, enc_len, &[]) {
            if len_bytes.len() == 2 {
                let l = u16::from_be_bytes([len_bytes[0], len_bytes[1]]);
                if l == 32 || l == 1232 {
                    return Some((nfs_key, aead, l));
                }
            }
        }
    }
    None
}

impl ServerVlessEncStream {
    pub async fn accept(
        reality: ServerRealityStream,
        server: Arc<VlessEncServer>,
    ) -> io::Result<Self> {
        let (r_reader, mut r_writer) = reality.into_split();
        let mut buf_reader = BufferedServerReader {
            inner: r_reader,
            buf: Vec::new(),
            xor: None,
        };

        let iv_vec = buf_reader.read_exact(16).await?;
        let iv: [u8; 16] = iv_vec.try_into().unwrap();

        let mut matched: Option<(Vec<u8>, VlessAead, u16)> = None;
        let mut prefix_50: Option<Vec<u8>> = None;

        if server.has_x25519 {
            let chunk = buf_reader.read_exact(32 + 18).await?;
            matched = try_match_x25519(
                &server.keys,
                server.xor_mode,
                &iv,
                &chunk[..32],
                &chunk[32..50],
            );
            if matched.is_none() {
                prefix_50 = Some(chunk);
            }
        }

        if matched.is_none() && server.has_mlkem {
            let raw_1106 = if let Some(mut p) = prefix_50.take() {
                let rest = buf_reader.read_exact(1088 + 18 - 50).await?;
                p.extend_from_slice(&rest);
                p
            } else {
                buf_reader.read_exact(1088 + 18).await?
            };
            matched = try_match_mlkem(
                &server.keys,
                server.xor_mode,
                &iv,
                &raw_1106[..1088],
                &raw_1106[1088..1106],
            );
        }

        let (nfs_key, mut nfs_aead, payload_len) = matched.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VLESS encryption handshake failed",
            )
        })?;

        if payload_len == 32 {
            // 0-RTT ticket resumption
            let enc_ticket = buf_reader.read_exact(32).await?;
            let ticket_plain = nfs_aead.open(None, &enc_ticket, &[])?;
            if ticket_plain.len() != 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid VLESS 0-RTT ticket length",
                ));
            }
            let ticket: [u8; 16] = ticket_plain.try_into().unwrap();
            let pfs_key = server.lookup_ticket(&ticket).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "VLESS 0-RTT ticket expired or unknown",
                )
            })?;

            let mut united_key = Vec::with_capacity(pfs_key.len() + nfs_key.len());
            united_key.extend_from_slice(&pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let peer_aead = VlessAead::new(&enc_ticket, &united_key);
            let mut server_random = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut server_random);
            let write_aead = VlessAead::new(&server_random, &united_key);

            if server.xor_mode == 2 {
                let mut xor_read = XorReadState::new(&united_key, &iv, 0);
                if !buf_reader.buf.is_empty() {
                    xor_read.transform(&mut buf_reader.buf);
                }
                buf_reader.xor = Some(xor_read);
            }
            let xor_write = if server.xor_mode == 2 {
                Some(XorWriteState::new(&united_key, &server_random, 16))
            } else {
                None
            };

            return Ok(Self {
                reader: ServerVlessEncReader {
                    united_key: united_key.clone(),
                    inner: buf_reader,
                    peer_aead,
                    direct_copy: false,
                },
                writer: ServerVlessEncWriter {
                    united_key,
                    inner: r_writer,
                    write_aead,
                    pre_write: Some(server_random.to_vec()),
                    xor: xor_write,
                    direct_copy: false,
                },
            });
        }

        // 1-RTT Handshake
        let enc_pfs_pub = buf_reader.read_exact(1184 + 32 + 16).await?;
        let pfs_pub = nfs_aead.open(None, &enc_pfs_pub, &[])?;
        if pfs_pub.len() != 1184 + 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VLESS PFS public key length",
            ));
        }

        let enc_pad_len = buf_reader.read_exact(18).await?;
        let pad_len_bytes = nfs_aead.open(None, &enc_pad_len, &[])?;
        if pad_len_bytes.len() != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VLESS padding length",
            ));
        }
        let pad_len = u16::from_be_bytes([pad_len_bytes[0], pad_len_bytes[1]]) as usize;
        if pad_len > 0 {
            let enc_pad = buf_reader.read_exact(pad_len).await?;
            let _ = nfs_aead.open(None, &enc_pad, &[])?;
        }

        let (server_pfs, pfs_key, ticket, flight) = {
            let mut rng = rand::thread_rng();
            type Ek = <MlKem768 as KemCore>::EncapsulationKey;
            let ek_encoded = Encoded::<Ek>::try_from(&pfs_pub[..1184]).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid client ML-KEM-768 encapsulation key",
                )
            })?;
            let ek = Ek::from_bytes(&ek_encoded);
            let (mlkem_ct, mlkem_ss) = ek.encapsulate(&mut rng).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("VLESS ML-KEM encapsulate failed: {e:?}"),
                )
            })?;

            let mut client_x25519 = [0u8; 32];
            client_x25519.copy_from_slice(&pfs_pub[1184..1216]);
            let srv_x25519 = StaticSecret::random_from_rng(&mut rng);
            let srv_x25519_pub = PublicKey::from(&srv_x25519);
            let x25519_ss = srv_x25519.diffie_hellman(&PublicKey::from(client_x25519));

            let mut server_pfs = Vec::with_capacity(1088 + 32);
            server_pfs.extend_from_slice(mlkem_ct.as_slice());
            server_pfs.extend_from_slice(srv_x25519_pub.as_bytes());

            let mut pfs_key = Vec::with_capacity(64);
            pfs_key.extend_from_slice(mlkem_ss.as_slice());
            pfs_key.extend_from_slice(x25519_ss.as_bytes());

            let mut ticket = [0u8; 16];
            ticket[0..2].copy_from_slice(&server.ticket_ttl_secs.to_be_bytes());
            rng.fill_bytes(&mut ticket[2..16]);

            let pad_plain_len = rng.gen_range(16..=128usize);
            let mut pad_plain = vec![0u8; pad_plain_len];
            rng.fill_bytes(&mut pad_plain);

            (server_pfs, pfs_key, ticket, pad_plain)
        };

        let mut united_key = Vec::with_capacity(pfs_key.len() + nfs_key.len());
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let peer_aead = VlessAead::new(&pfs_pub, &united_key);
        let mut write_aead = VlessAead::new(&server_pfs, &united_key);

        let enc_server_pfs = nfs_aead.seal(Some(&MAX_NONCE), &server_pfs, &[])?;
        let enc_ticket = write_aead.seal(None, &ticket, &[])?;
        let enc_pad_len_val = (flight.len() + 16) as u16;
        let enc_pad_len = write_aead.seal(None, &enc_pad_len_val.to_be_bytes(), &[])?;
        let enc_pad = write_aead.seal(None, &flight, &[])?;

        server.store_ticket(ticket, pfs_key);

        let mut server_flight =
            Vec::with_capacity(enc_server_pfs.len() + enc_ticket.len() + enc_pad_len.len() + enc_pad.len());
        server_flight.extend_from_slice(&enc_server_pfs);
        server_flight.extend_from_slice(&enc_ticket);
        server_flight.extend_from_slice(&enc_pad_len);
        server_flight.extend_from_slice(&enc_pad);
        r_writer.write_data(&server_flight).await?;

        if server.xor_mode == 2 {
            let mut xor_read = XorReadState::new(&united_key, &iv, 0);
            if !buf_reader.buf.is_empty() {
                xor_read.transform(&mut buf_reader.buf);
            }
            buf_reader.xor = Some(xor_read);
        }
        let xor_write = if server.xor_mode == 2 {
            Some(XorWriteState::new(&united_key, &ticket, 0))
        } else {
            None
        };

        Ok(Self {
            reader: ServerVlessEncReader {
                united_key: united_key.clone(),
                inner: buf_reader,
                peer_aead,
                direct_copy: false,
            },
            writer: ServerVlessEncWriter {
                united_key,
                inner: r_writer,
                write_aead,
                pre_write: None,
                xor: xor_write,
                direct_copy: false,
            },
        })
    }

    pub fn into_split(self) -> (ServerVlessEncReader, ServerVlessEncWriter) {
        (self.reader, self.writer)
    }
}

impl ServerVlessEncReader {
    /// Penetrate VlessEnc AEAD layer only (keeps outer REALITY TLS and optional XorState active).
    pub fn enable_direct_copy(&mut self) -> Vec<u8> {
        self.direct_copy = true;
        std::mem::take(&mut self.inner.buf)
    }

    pub async fn read_record_bytes(&mut self) -> io::Result<Vec<u8>> {
        if self.direct_copy {
            if !self.inner.buf.is_empty() {
                return Ok(std::mem::take(&mut self.inner.buf));
            }
            let mut chunk = self.inner.inner.read_record_bytes().await?;
            if !chunk.is_empty() {
                if let Some(xor) = self.inner.xor.as_mut() {
                    xor.transform(&mut chunk);
                }
            }
            return Ok(chunk);
        }

        let Some(hdr_vec) = self.inner.read_exact_or_eof(5).await? else {
            return Ok(Vec::new());
        };
        let hdr: [u8; 5] = hdr_vec.try_into().unwrap();
        let l = decode_header(&hdr)?;
        let peer_data = self.inner.read_exact(l).await?;
        let rekey = self.peer_aead.is_max_nonce();
        let plain = self.peer_aead.open(None, &peer_data, &hdr)?;
        if rekey {
            let mut ctx = Vec::with_capacity(5 + peer_data.len());
            ctx.extend_from_slice(&hdr);
            ctx.extend_from_slice(&peer_data);
            self.peer_aead = VlessAead::new(&ctx, &self.united_key);
        }
        Ok(plain)
    }
}

impl ServerVlessEncWriter {
    /// Penetrate VlessEnc AEAD layer only (keeps outer REALITY TLS and optional XorState active).
    pub fn enable_direct_copy(&mut self) {
        self.direct_copy = true;
    }

    pub async fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() && self.pre_write.is_none() {
            return Ok(());
        }
        if self.direct_copy {
            let mut buf = Vec::new();
            if let Some(pre) = self.pre_write.take() {
                buf.extend_from_slice(&pre);
            }
            buf.extend_from_slice(data);
            if let Some(xor) = self.xor.as_mut() {
                xor.transform(&mut buf);
            }
            return self.inner.write_data(&buf).await;
        }

        let mut out = Vec::with_capacity(data.len() + 64);
        if let Some(pre) = self.pre_write.take() {
            out.extend_from_slice(&pre);
        }
        for chunk in data.chunks(8192) {
            let mut hdr = [0u8; 5];
            encode_header(&mut hdr, chunk.len() + 16);
            let rekey = self.write_aead.is_max_nonce();
            let ct = self.write_aead.seal(None, chunk, &hdr)?;
            let start = out.len();
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&ct);
            if rekey {
                self.write_aead = VlessAead::new(&out[start..], &self.united_key);
            }
        }
        if let Some(xor) = self.xor.as_mut() {
            xor.transform(&mut out);
        }
        self.inner.write_data(&out).await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        if let Some(mut pre) = self.pre_write.take() {
            if let Some(xor) = self.xor.as_mut() {
                xor.transform(&mut pre);
            }
            let _ = self.inner.write_data(&pre).await;
        }
        self.inner.shutdown().await
    }
}

pub enum ServerTransportReader {
    Plain(ServerRealityReader),
    Encrypted(ServerVlessEncReader),
}

pub enum ServerTransportWriter {
    Plain(ServerRealityWriter),
    Encrypted(ServerVlessEncWriter),
}

impl ServerTransportReader {
    pub fn enable_direct_copy(&mut self) -> Vec<u8> {
        match self {
            Self::Plain(r) => r.enable_direct_copy(),
            Self::Encrypted(r) => r.enable_direct_copy(),
        }
    }

    pub async fn read_record_bytes(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::Plain(r) => r.read_record_bytes().await,
            Self::Encrypted(r) => r.read_record_bytes().await,
        }
    }
}

impl ServerTransportWriter {
    pub fn enable_direct_copy(&mut self) {
        match self {
            Self::Plain(w) => w.enable_direct_copy(),
            Self::Encrypted(w) => w.enable_direct_copy(),
        }
    }

    pub async fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.write_data(data).await,
            Self::Encrypted(w) => w.write_data(data).await,
        }
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.shutdown().await,
            Self::Encrypted(w) => w.shutdown().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_derive_x25519_and_mlkem_pairs() {
        let (dec_x, enc_x) = generate_vless_enc_pair("native", false, 600);
        assert!(dec_x.starts_with("mlkem768x25519plus.native.600s."));
        assert!(enc_x.starts_with("mlkem768x25519plus.native.0rtt."));
        let parsed_x = parse_vless_decryption(&dec_x).unwrap();
        assert_eq!(parsed_x.xor_mode, 0);
        assert_eq!(parsed_x.ticket_ttl_secs, 600);
        assert_eq!(parsed_x.keys.len(), 1);
        assert_eq!(parsed_x.keys[0].len(), 32);
        assert_eq!(derive_client_encryption_from_decryption(&dec_x).unwrap(), enc_x);
        assert!(VlessEncServer::from_config(&parsed_x).is_ok());

        let (dec_m, enc_m) = generate_vless_enc_pair("random", true, 0);
        assert!(dec_m.starts_with("mlkem768x25519plus.random.0s."));
        assert!(enc_m.starts_with("mlkem768x25519plus.random.1rtt."));
        let parsed_m = parse_vless_decryption(&dec_m).unwrap();
        assert_eq!(parsed_m.xor_mode, 2);
        assert_eq!(parsed_m.ticket_ttl_secs, 0);
        assert_eq!(parsed_m.keys.len(), 1);
        assert_eq!(parsed_m.keys[0].len(), 64);
        assert_eq!(derive_client_encryption_from_decryption(&dec_m).unwrap(), enc_m);
        assert!(VlessEncServer::from_config(&parsed_m).is_ok());

        // Accept "0rtt" / "1rtt" shorthand and xorpub mode
        let dec_short = dec_x.replace(".600s.", ".0rtt.").replace(".native.", ".xorpub.");
        let p_short = parse_vless_decryption(&dec_short).unwrap();
        assert_eq!(p_short.xor_mode, 1);
        assert_eq!(p_short.ticket_ttl_secs, 600);

        // Reject invalid inputs
        assert!(parse_vless_decryption("mlkem768x25519plus.bad.0rtt.AAAA").is_err());
        assert!(parse_vless_decryption("none").is_err());
        assert_eq!(derive_client_encryption_from_decryption("none").unwrap(), "none");
        assert_eq!(derive_client_encryption_from_decryption("").unwrap(), "none");
    }

    #[test]
    fn vless_enc_0rtt_ticket_and_xor_roundtrip() {
        // Verify server stores and retrieves tickets with TTL and enforces XorWrite/XorRead alignment
        let (dec, _enc) = generate_vless_enc_pair("random", false, 600);
        let cfg = parse_vless_decryption(&dec).unwrap();
        let srv = VlessEncServer::from_config(&cfg).unwrap();
        let ticket = [7u8; 16];
        let pfs_key = vec![0x42u8; 64];
        srv.store_ticket(ticket, pfs_key.clone());
        assert_eq!(srv.lookup_ticket(&ticket), Some(pfs_key));
        assert_eq!(srv.lookup_ticket(&[8u8; 16]), None);

        // Verify XorWriteState / XorReadState roundtrip with skip=16 (0-RTT server_random)
        let united = vec![0xaa; 96];
        let iv = [0x11; 16];
        let mut w = XorWriteState::new(&united, &iv, 16);
        let mut r = XorReadState::new(&united, &iv, 16);
        let mut buf = Vec::new();
        buf.extend_from_slice(&iv);
        let mut hdr = [0u8; 5];
        encode_header(&mut hdr, 32);
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(&[0x55; 32]);
        let orig = buf.clone();
        w.transform(&mut buf);
        assert_eq!(&buf[..16], &orig[..16]);
        assert_ne!(&buf[16..21], &orig[16..21]);
        assert_eq!(&buf[21..], &orig[21..]);
        r.transform(&mut buf);
        assert_eq!(buf, orig);
    }
}
