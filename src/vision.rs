use crate::vless;
use crate::vless_enc::{ServerTransportReader, ServerTransportWriter};
use rand::{Rng, RngCore};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const BUF_SIZE: usize = 65536;
const TESTSEED: [u32; 4] = [900, 500, 900, 256];

const CMD_CONTINUE: u8 = 0x00;
const CMD_END: u8 = 0x01;
const CMD_DIRECT: u8 = 0x02;

const TLS_CLIENT_HS_START: [u8; 2] = [0x16, 0x03];
const TLS_SERVER_HS_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_APP_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

#[derive(Debug)]
pub struct TrafficState {
    pub user_uuid: [u8; 16],
    pub number_of_packet_to_filter: i32,
    pub enable_xtls: bool,
    pub is_tls12_or_above: bool,
    pub is_tls: bool,
    pub cipher: u16,
    pub remaining_server_hello: i32,

    pub downlink_is_padding: bool,

    pub uplink_within_padding: bool,
    pub uplink_direct_copy: bool,
    pub remaining_command: i32,
    pub remaining_content: i32,
    pub remaining_padding: i32,
    pub current_command: i32,
    pub uuid_prefix_buf: Vec<u8>,
}

impl TrafficState {
    pub fn new(user_uuid: [u8; 16]) -> Self {
        Self {
            user_uuid,
            number_of_packet_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
            downlink_is_padding: true,
            uplink_within_padding: true,
            uplink_direct_copy: false,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            uuid_prefix_buf: Vec::new(),
        }
    }
}

fn is_xtls_allowed_cipher(cipher: u16) -> bool {
    matches!(cipher, 0x1301 | 0x1302 | 0x1303 | 0x1304)
}

pub fn xtls_filter_tls(chunks: &[&[u8]], state: &mut TrafficState) {
    for &b in chunks {
        if b.is_empty() {
            continue;
        }
        state.number_of_packet_to_filter -= 1;
        if b.len() >= 6 {
            if b[0..3] == TLS_SERVER_HS_START && b[5] == 0x02 {
                state.remaining_server_hello = ((b[3] as i32) << 8 | (b[4] as i32)) + 5;
                state.is_tls12_or_above = true;
                state.is_tls = true;
                if b.len() >= 79 && state.remaining_server_hello >= 79 {
                    let sid_len = b[43] as usize;
                    if 43 + sid_len + 3 <= b.len() {
                        state.cipher =
                            ((b[43 + sid_len + 1] as u16) << 8) | (b[43 + sid_len + 2] as u16);
                    }
                }
            } else if b[0..2] == TLS_CLIENT_HS_START && b[5] == 0x01 {
                state.is_tls = true;
            }
        }
        if state.remaining_server_hello > 0 {
            let end = (state.remaining_server_hello as usize).min(b.len());
            state.remaining_server_hello -= b.len() as i32;
            if b[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS)
            {
                state.cipher = 0x1301;
                state.enable_xtls = is_xtls_allowed_cipher(state.cipher);
                state.number_of_packet_to_filter = 0;
                break;
            } else if state.remaining_server_hello <= 0 {
                state.enable_xtls = false;
                state.number_of_packet_to_filter = 0;
                break;
            }
        }
    }
}

fn reshape_slice(buf: &[u8]) -> Vec<&[u8]> {
    const MAX_CHUNK: usize = 8192;
    let mut out = Vec::with_capacity((buf.len() / MAX_CHUNK) + 1);
    let mut pos = 0;
    while pos < buf.len() {
        let end = (pos + MAX_CHUNK).min(buf.len());
        out.push(&buf[pos..end]);
        pos = end;
    }
    if out.is_empty() {
        out.push(&[]);
    }
    out
}

fn is_complete_record(chunks: &[&[u8]]) -> bool {
    let total_len: usize = chunks.iter().map(|c| c.len()).sum();
    if total_len < 5 {
        return false;
    }
    let mut header = [0u8; 5];
    let mut copied = 0;
    for c in chunks {
        for &b in *c {
            header[copied] = b;
            copied += 1;
            if copied == 5 {
                break;
            }
        }
        if copied == 5 {
            break;
        }
    }
    if !matches!(header[0], 0x14..=0x17) || header[1] != 0x03 {
        return false;
    }
    let expected = 5 + u16::from_be_bytes([header[3], header[4]]) as usize;
    total_len >= expected
}

pub fn xtls_padding(
    out: &mut Vec<u8>,
    content: &[u8],
    command: u8,
    write_once_uuid: &mut Option<[u8; 16]>,
    long_padding: bool,
) {
    let mut rng = rand::thread_rng();
    let content_len = content.len() as u16;
    let mut padding_len: usize = if content_len < TESTSEED[0] as u16 && long_padding {
        let l = rng.gen_range(0..=TESTSEED[1] as usize)
            + (TESTSEED[0] as usize)
            - (content_len as usize);
        l.min(65535)
    } else {
        rng.gen_range(0..=TESTSEED[3] as usize)
    };
    if padding_len > 65535 - content_len as usize && command == CMD_CONTINUE {
        padding_len = padding_len.min(256);
    }

    if let Some(uuid) = write_once_uuid.take() {
        out.extend_from_slice(&uuid);
    }
    out.push(command);
    out.extend_from_slice(&content_len.to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    let start = out.len();
    out.resize(start + padding_len, 0);
    rng.fill_bytes(&mut out[start..start + padding_len]);
}

pub fn xtls_unpadding(chunk: &[u8], state: &mut TrafficState, out: &mut Vec<u8>) {
    let mut b = chunk;
    if state.remaining_command == -1
        && state.remaining_content == -1
        && state.remaining_padding == -1
    {
        if !state.uuid_prefix_buf.is_empty() {
            state.uuid_prefix_buf.extend_from_slice(chunk);
            if state.uuid_prefix_buf.len() < 16 {
                return;
            }
            if state.uuid_prefix_buf[..16] == state.user_uuid {
                let rem = state.uuid_prefix_buf.split_off(16);
                state.uuid_prefix_buf.clear();
                state.remaining_command = 5;
                xtls_unpadding(&rem, state, out);
                return;
            } else {
                out.extend_from_slice(&state.uuid_prefix_buf);
                state.uuid_prefix_buf.clear();
                state.uplink_within_padding = false;
                return;
            }
        }
        if b.len() < 16 {
            state.uuid_prefix_buf.extend_from_slice(b);
            return;
        }
        if b[..16] == state.user_uuid {
            b = &b[16..];
            state.remaining_command = 5;
        } else {
            out.extend_from_slice(b);
            state.uplink_within_padding = false;
            return;
        }
    }

    let mut pos = 0;
    while pos < b.len() {
        if state.remaining_command > 0 {
            let data = b[pos];
            pos += 1;
            match state.remaining_command {
                5 => state.current_command = data as i32,
                4 => state.remaining_content = (data as i32) << 8,
                3 => state.remaining_content |= data as i32,
                2 => state.remaining_padding = (data as i32) << 8,
                1 => state.remaining_padding |= data as i32,
                _ => unreachable!(),
            }
            state.remaining_command -= 1;
        } else if state.remaining_content > 0 {
            let take = (state.remaining_content as usize).min(b.len() - pos);
            out.extend_from_slice(&b[pos..pos + take]);
            pos += take;
            state.remaining_content -= take as i32;
        } else {
            let take = (state.remaining_padding as usize).min(b.len() - pos);
            pos += take;
            state.remaining_padding -= take as i32;
        }

        if state.remaining_command <= 0
            && state.remaining_content <= 0
            && state.remaining_padding <= 0
        {
            if state.current_command == 0 {
                state.remaining_command = 5;
            } else {
                state.remaining_command = -1;
                state.remaining_content = -1;
                state.remaining_padding = -1;
                if pos < b.len() {
                    out.extend_from_slice(&b[pos..]);
                }
                break;
            }
        }
    }
}

pub fn process_uplink_chunk(chunk: &[u8], state: &mut TrafficState, out: &mut Vec<u8>) -> bool {
    out.clear();
    let mut newly_direct = false;

    if state.uplink_within_padding || state.number_of_packet_to_filter > 0 {
        xtls_unpadding(chunk, state, out);
        if state.remaining_content > 0
            || state.remaining_padding > 0
            || state.current_command == 0
        {
            state.uplink_within_padding = true;
        } else if state.current_command == 1 {
            state.uplink_within_padding = false;
        } else if state.current_command == 2 {
            state.uplink_within_padding = false;
            if !state.uplink_direct_copy {
                state.uplink_direct_copy = true;
                newly_direct = true;
            }
        }
    } else {
        out.extend_from_slice(chunk);
    }

    if state.number_of_packet_to_filter > 0 && !out.is_empty() {
        let slice = out.as_slice();
        xtls_filter_tls(&[slice], state);
    }

    newly_direct
}

pub fn process_downlink_padding(
    payload: &[u8],
    state: &mut TrafficState,
    write_once_uuid: &mut Option<[u8; 16]>,
    out: &mut Vec<u8>,
) -> bool {
    let chunks = reshape_slice(payload);
    if state.number_of_packet_to_filter > 0 {
        xtls_filter_tls(&chunks, state);
    }

    let is_complete = is_complete_record(&chunks);
    let mut long_padding = state.is_tls;
    let mut switch_to_direct = false;

    for (idx, &chunk) in chunks.iter().enumerate() {
        if state.is_tls
            && chunk.len() >= 6
            && chunk[..3] == TLS_APP_DATA_START
            && is_complete
        {
            if state.enable_xtls {
                switch_to_direct = true;
            }
            let cmd = if idx == chunks.len() - 1 {
                if state.enable_xtls {
                    CMD_DIRECT
                } else {
                    CMD_END
                }
            } else {
                CMD_CONTINUE
            };
            xtls_padding(out, chunk, cmd, write_once_uuid, true);
            state.downlink_is_padding = false;
            long_padding = false;
            continue;
        } else if !state.is_tls12_or_above && state.number_of_packet_to_filter <= 1 {
            state.downlink_is_padding = false;
            xtls_padding(out, chunk, CMD_END, write_once_uuid, long_padding);
            for &rem in &chunks[idx + 1..] {
                out.extend_from_slice(rem);
            }
            break;
        }

        let cmd = if idx == chunks.len() - 1 && !state.downlink_is_padding {
            if state.enable_xtls {
                CMD_DIRECT
            } else {
                CMD_END
            }
        } else {
            CMD_CONTINUE
        };
        xtls_padding(out, chunk, cmd, write_once_uuid, long_padding);
    }

    switch_to_direct
}

pub fn is_vision_flow(flow: &str) -> bool {
    matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
}

pub async fn proxy_tcp_vision(
    mut r_reader: ServerTransportReader,
    mut r_writer: ServerTransportWriter,
    remote: TcpStream,
    uuid: [u8; 16],
    flow: &str,
    initial_uplink: Vec<u8>,
    idle_timeout: Duration,
) -> io::Result<()> {
    let _ = remote.set_nodelay(true);
    let (mut rem_read, mut rem_write) = remote.into_split();

    let is_vision = is_vision_flow(flow);
    let state = Arc::new(Mutex::new(TrafficState::new(uuid)));

    // Client -> Remote (uplink unpadding)
    let up_state = Arc::clone(&state);
    let uplink = async move {
        let mut decoded = Vec::with_capacity(BUF_SIZE);
        if !initial_uplink.is_empty() {
            if is_vision {
                let newly_direct = {
                    let mut st = up_state.lock().unwrap();
                    process_uplink_chunk(&initial_uplink, &mut st, &mut decoded)
                };
                if !decoded.is_empty() {
                    rem_write.write_all(&decoded).await?;
                }
                if newly_direct {
                    let extra = r_reader.enable_direct_copy();
                    if !extra.is_empty() {
                        rem_write.write_all(&extra).await?;
                    }
                }
            } else {
                rem_write.write_all(&initial_uplink).await?;
            }
        }

        loop {
            let chunk = match tokio::time::timeout(idle_timeout, r_reader.read_record_bytes()).await
            {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            if chunk.is_empty() {
                break;
            }

            if !is_vision {
                rem_write.write_all(&chunk).await?;
                continue;
            }

            let (already_direct, newly_direct) = {
                let mut st = up_state.lock().unwrap();
                if st.uplink_direct_copy {
                    (true, false)
                } else {
                    let nd = process_uplink_chunk(&chunk, &mut st, &mut decoded);
                    (false, nd)
                }
            };

            if already_direct {
                rem_write.write_all(&chunk).await?;
            } else {
                if !decoded.is_empty() {
                    rem_write.write_all(&decoded).await?;
                }
                if newly_direct {
                    let extra = r_reader.enable_direct_copy();
                    if !extra.is_empty() {
                        rem_write.write_all(&extra).await?;
                    }
                }
            }
        }

        let _ = rem_write.shutdown().await;
        Ok::<(), io::Error>(())
    };

    // Remote -> Client (downlink padding + response header)
    let down_state = Arc::clone(&state);
    let mut write_once_uuid = if is_vision { Some(uuid) } else { None };
    let downlink = async move {
        let mut buf = vec![0u8; BUF_SIZE];
        let mut out = Vec::with_capacity(BUF_SIZE + 512);
        let resp_hdr = vless::response_header();
        out.extend_from_slice(&resp_hdr);

        let mut sent_header = false;
        let mut downlink_direct_copy = false;

        loop {
            let n = match tokio::time::timeout(idle_timeout, rem_read.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            if n == 0 {
                if !sent_header {
                    r_writer.write_data(&resp_hdr).await?;
                }
                break;
            }

            if !is_vision || downlink_direct_copy {
                if !sent_header {
                    out.extend_from_slice(&buf[..n]);
                    r_writer.write_data(&out).await?;
                    sent_header = true;
                } else {
                    r_writer.write_data(&buf[..n]).await?;
                }
                continue;
            }

            if !sent_header {
                let switch = {
                    let mut st = down_state.lock().unwrap();
                    process_downlink_padding(&buf[..n], &mut st, &mut write_once_uuid, &mut out)
                };
                r_writer.write_data(&out).await?;
                sent_header = true;
                if switch {
                    r_writer.enable_direct_copy();
                    downlink_direct_copy = true;
                }
                continue;
            }

            let (is_padding, switch) = {
                let mut st = down_state.lock().unwrap();
                if st.downlink_is_padding {
                    out.clear();
                    let sw = process_downlink_padding(
                        &buf[..n],
                        &mut st,
                        &mut write_once_uuid,
                        &mut out,
                    );
                    (true, sw)
                } else {
                    (false, false)
                }
            };

            if is_padding {
                r_writer.write_data(&out).await?;
                if switch {
                    r_writer.enable_direct_copy();
                    downlink_direct_copy = true;
                }
            } else {
                r_writer.write_data(&buf[..n]).await?;
            }
        }

        let _ = r_writer.shutdown().await;
        Ok::<(), io::Error>(())
    };

    tokio::select! {
        r = uplink => r,
        r = downlink => r,
    }
}
