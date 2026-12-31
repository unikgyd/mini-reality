use crate::vless_enc::ServerTransportReader;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const VLESS_VERSION: u8 = 0;
pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const CMD_MUX: u8 = 3;

pub const ADDR_IPV4: u8 = 1;
pub const ADDR_DOMAIN: u8 = 2;
pub const ADDR_IPV6: u8 = 3;

#[derive(Debug, Clone)]
pub enum VlessTarget {
    Tcp(String, u16),
    Udp(String, u16),
    Mux,
}

#[derive(Debug, Clone)]
pub struct VlessRequest {
    pub uuid: [u8; 16],
    pub flow: String,
    pub target: VlessTarget,
    pub remainder: Vec<u8>,
}

fn parse_flow_from_addons(addons: &[u8]) -> String {
    // Protobuf Addons { string Flow = 1; }
    let mut pos = 0;
    while pos + 2 <= addons.len() {
        let tag = addons[pos];
        let len = addons[pos + 1] as usize;
        pos += 2;
        if pos + len > addons.len() {
            break;
        }
        if tag == 0x0a {
            if let Ok(s) = std::str::from_utf8(&addons[pos..pos + len]) {
                return s.to_string();
            }
        }
        pos += len;
    }
    String::new()
}

async fn ensure_bytes(
    buf: &mut Vec<u8>,
    reader: &mut ServerTransportReader,
    need: usize,
) -> io::Result<()> {
    while buf.len() < need {
        let chunk = reader.read_record_bytes().await?;
        if chunk.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside VLESS request header",
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(())
}

pub async fn read_request_header(
    reader: &mut ServerTransportReader,
    allowed_uuids: &[[u8; 16]],
) -> io::Result<VlessRequest> {
    let mut buf = Vec::with_capacity(256);

    ensure_bytes(&mut buf, reader, 18).await?;
    if buf[0] != VLESS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported VLESS version: {}", buf[0]),
        ));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[1..17]);
    if !allowed_uuids.contains(&uuid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VLESS UUID rejected",
        ));
    }

    let addons_len = buf[17] as usize;
    let cmd_offset = 18 + addons_len;
    ensure_bytes(&mut buf, reader, cmd_offset + 1).await?;
    let flow = parse_flow_from_addons(&buf[18..cmd_offset]);
    let cmd = buf[cmd_offset];
    let mut pos = cmd_offset + 1;

    let target = if cmd == CMD_MUX {
        VlessTarget::Mux
    } else if cmd == CMD_TCP || cmd == CMD_UDP {
        ensure_bytes(&mut buf, reader, pos + 3).await?;
        let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let atype = buf[pos + 2];
        pos += 3;
        let host = match atype {
            ADDR_IPV4 => {
                ensure_bytes(&mut buf, reader, pos + 4).await?;
                let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
                pos += 4;
                ip.to_string()
            }
            ADDR_DOMAIN => {
                ensure_bytes(&mut buf, reader, pos + 1).await?;
                let dlen = buf[pos] as usize;
                pos += 1;
                ensure_bytes(&mut buf, reader, pos + dlen).await?;
                let domain = String::from_utf8(buf[pos..pos + dlen].to_vec()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid domain UTF-8")
                })?;
                pos += dlen;
                domain
            }
            ADDR_IPV6 => {
                ensure_bytes(&mut buf, reader, pos + 16).await?;
                let octets: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                pos += 16;
                Ipv6Addr::from(octets).to_string()
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown VLESS address type {other}"),
                ));
            }
        };
        if cmd == CMD_TCP {
            VlessTarget::Tcp(host, port)
        } else {
            VlessTarget::Udp(host, port)
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported VLESS command {cmd}"),
        ));
    };

    Ok(VlessRequest {
        uuid,
        flow,
        target,
        remainder: buf.split_off(pos),
    })
}

pub fn response_header() -> [u8; 2] {
    [VLESS_VERSION, 0x00]
}
