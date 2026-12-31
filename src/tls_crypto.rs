use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use std::io;

pub const TLS_RECORD_HEADER_LEN: usize = 5;
pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CONTENT_ALERT: u8 = 21;
pub const CONTENT_HANDSHAKE: u8 = 22;
pub const CONTENT_APPLICATION_DATA: u8 = 23;

pub const HS_CLIENT_HELLO: u8 = 1;
pub const HS_SERVER_HELLO: u8 = 2;
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const HS_CERTIFICATE: u8 = 11;
pub const HS_CERTIFICATE_VERIFY: u8 = 15;
pub const HS_FINISHED: u8 = 20;
pub const HS_KEY_UPDATE: u8 = 24;

pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const SIG_ED25519: u16 = 0x0807;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub fn to_u16(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    /// Prefer AES-128-GCM (fastest with AES-NI on x86_64 and ARMv8 Crypto on Oracle ARM),
    /// then AES-256-GCM, then ChaCha20-Poly1305.
    pub fn select_preferred(offered: &[u16]) -> Option<Self> {
        if offered.contains(&0x1301) {
            Some(Self::Aes128GcmSha256)
        } else if offered.contains(&0x1302) {
            Some(Self::Aes256GcmSha384)
        } else if offered.contains(&0x1303) {
            Some(Self::ChaCha20Poly1305Sha256)
        } else {
            None
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }
}

#[derive(Clone)]
enum AeadCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

/// Pre-expanded TLS 1.3 record cipher keys with in-place AEAD encryption/decryption.
#[derive(Clone)]
pub struct TrafficKeys {
    suite: CipherSuite,
    app_secret: Vec<u8>,
    cipher: AeadCipher,
    iv: [u8; 12],
    seq: u64,
}

fn build_aead_and_iv(suite: CipherSuite, secret: &[u8]) -> io::Result<(AeadCipher, [u8; 12])> {
    let key = hkdf_expand_label(suite, secret, b"key", &[], suite.key_len())?;
    let iv_vec = hkdf_expand_label(suite, secret, b"iv", &[], 12)?;
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);
    let cipher = match suite {
        CipherSuite::Aes128GcmSha256 => {
            AeadCipher::Aes128(Box::new(Aes128Gcm::new_from_slice(&key).map_err(crypto_err)?))
        }
        CipherSuite::Aes256GcmSha384 => {
            AeadCipher::Aes256(Box::new(Aes256Gcm::new_from_slice(&key).map_err(crypto_err)?))
        }
        CipherSuite::ChaCha20Poly1305Sha256 => AeadCipher::ChaCha20(Box::new(
            ChaCha20Poly1305::new_from_slice(&key).map_err(crypto_err)?,
        )),
    };
    Ok((cipher, iv))
}

impl TrafficKeys {
    pub fn from_secret(suite: CipherSuite, secret: &[u8]) -> io::Result<Self> {
        let (cipher, iv) = build_aead_and_iv(suite, secret)?;
        Ok(Self {
            suite,
            app_secret: secret.to_vec(),
            cipher,
            iv,
            seq: 0,
        })
    }

    pub fn update_traffic_secret(&mut self) -> io::Result<()> {
        let new_secret = hkdf_expand_label(
            self.suite,
            &self.app_secret,
            b"traffic upd",
            &[],
            self.suite.hash_len(),
        )?;
        let (cipher, iv) = build_aead_and_iv(self.suite, &new_secret)?;
        self.app_secret = new_secret;
        self.cipher = cipher;
        self.iv = iv;
        self.seq = 0;
        Ok(())
    }

    #[inline]
    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "TLS sequence number overflow",
            ));
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    pub fn encrypt_record_into(
        &mut self,
        inner_type: u8,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let nonce_bytes = self.next_nonce()?;
        let ct_len = payload.len() + 1 + 16;
        let aad = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            ct_len as u8,
        ];
        let start = out.len();
        out.reserve(TLS_RECORD_HEADER_LEN + ct_len);
        out.extend_from_slice(&aad);
        out.extend_from_slice(payload);
        out.push(inner_type);

        let nonce = Nonce::from_slice(&nonce_bytes);
        let body = &mut out[start + TLS_RECORD_HEADER_LEN..];
        let tag = match &self.cipher {
            AeadCipher::Aes128(c) => c
                .encrypt_in_place_detached(nonce, &aad, body)
                .map_err(crypto_err)?,
            AeadCipher::Aes256(c) => c
                .encrypt_in_place_detached(nonce, &aad, body)
                .map_err(crypto_err)?,
            AeadCipher::ChaCha20(c) => c
                .encrypt_in_place_detached(nonce, &aad, body)
                .map_err(crypto_err)?,
        };
        out.extend_from_slice(tag.as_slice());
        Ok(())
    }

    pub fn encrypt_record(&mut self, inner_type: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(TLS_RECORD_HEADER_LEN + payload.len() + 17);
        self.encrypt_record_into(inner_type, payload, &mut out)?;
        Ok(out)
    }

    pub fn decrypt_record_in_place<'a>(
        &mut self,
        header: &[u8; 5],
        buf: &'a mut [u8],
    ) -> io::Result<(u8, &'a [u8])> {
        if buf.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 ciphertext shorter than AEAD tag",
            ));
        }
        let nonce_bytes = self.next_nonce()?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct_len = buf.len() - 16;
        let (body, tag_slice) = buf.split_at_mut(ct_len);
        let tag = Tag::from_slice(tag_slice);

        match &self.cipher {
            AeadCipher::Aes128(c) => c
                .decrypt_in_place_detached(nonce, header, body, tag)
                .map_err(crypto_err)?,
            AeadCipher::Aes256(c) => c
                .decrypt_in_place_detached(nonce, header, body, tag)
                .map_err(crypto_err)?,
            AeadCipher::ChaCha20(c) => c
                .decrypt_in_place_detached(nonce, header, body, tag)
                .map_err(crypto_err)?,
        };

        let mut end = body.len();
        while end > 0 && body[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 record missing inner content type",
            ));
        }
        let inner_type = body[end - 1];
        Ok((inner_type, &body[..end - 1]))
    }

    pub fn decrypt_record(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let mut buf = ciphertext.to_vec();
        let (t, plain) = self.decrypt_record_in_place(header, &mut buf)?;
        let len = plain.len();
        buf.truncate(len);
        Ok((t, buf))
    }
}

pub fn crypto_err<E: std::fmt::Debug>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("TLS crypto error: {e:?}"))
}

pub enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    pub fn new(suite: CipherSuite, messages: &[&[u8]]) -> Self {
        match suite {
            CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut h = Sha256::new();
                for m in messages {
                    h.update(m);
                }
                Self::Sha256(h)
            }
            CipherSuite::Aes256GcmSha384 => {
                let mut h = Sha384::new();
                for m in messages {
                    h.update(m);
                }
                Self::Sha384(h)
            }
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    pub fn current_hash(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().to_vec(),
            Self::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

pub fn empty_hash(suite: CipherSuite) -> Vec<u8> {
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            Sha256::digest([]).to_vec()
        }
        CipherSuite::Aes256GcmSha384 => Sha384::digest([]).to_vec(),
    }
}

pub fn hkdf_extract(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
            prk.to_vec()
        }
        CipherSuite::Aes256GcmSha384 => {
            let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
            prk.to_vec()
        }
    }
}

pub fn hkdf_expand_label(
    suite: CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
) -> io::Result<Vec<u8>> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; length];
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            let hk = Hkdf::<Sha256>::from_prk(secret).map_err(crypto_err)?;
            hk.expand(&info, &mut out).map_err(crypto_err)?;
        }
        CipherSuite::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).map_err(crypto_err)?;
            hk.expand(&info, &mut out).map_err(crypto_err)?;
        }
    }
    Ok(out)
}

pub fn hmac_verify_data(
    suite: CipherSuite,
    finished_key: &[u8],
    transcript_hash: &[u8],
) -> io::Result<Vec<u8>> {
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(finished_key).map_err(crypto_err)?;
            mac.update(transcript_hash);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        CipherSuite::Aes256GcmSha384 => {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(finished_key).map_err(crypto_err)?;
            mac.update(transcript_hash);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
