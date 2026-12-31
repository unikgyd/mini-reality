use crate::vision::{is_vision_flow, process_downlink_padding, process_uplink_chunk, TrafficState};
use crate::vless;
use crate::vless_enc::{ServerTransportReader, ServerTransportWriter};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const MAX_UDP_TARGETS_PER_MUX: usize = 256;

struct XudpDecoder {
    buf: Vec<u8>,
}

#[derive(Debug)]
enum XudpFrame {
    Data {
        session_id: [u8; 2],
        dest: Option<SocketAddr>,
        global_id: Option<[u8; 8]>,
        payload: Vec<u8>,
    },
    End {
        session_id: [u8; 2],
    },
    KeepAlive,
}

impl XudpDecoder {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn next_frame(&mut self) -> io::Result<Option<XudpFrame>> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let meta_len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if meta_len < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid XUDP meta len {meta_len}"),
            ));
        }
        let meta_end = 2 + meta_len;
        if self.buf.len() < meta_end {
            return Ok(None);
        }
        let meta = &self.buf[2..meta_end];
        let session_id = [meta[0], meta[1]];
        let status = meta[2];
        let opt = meta[3];

        let mut dest = None;
        let mut global_id = None;
        if status == 1 || status == 2 {
            if meta_len > 4 && meta[4] == 2 {
                let (addr, consumed) = parse_addr_port(&meta[5..])?;
                dest = addr;
                let rest = &meta[5 + consumed..];
                if status == 1 && rest.len() >= 8 {
                    let mut gid = [0u8; 8];
                    gid.copy_from_slice(&rest[..8]);
                    global_id = Some(gid);
                }
            }
        }

        if opt == 1 {
            if self.buf.len() < meta_end + 2 {
                return Ok(None);
            }
            let plen = u16::from_be_bytes([self.buf[meta_end], self.buf[meta_end + 1]]) as usize;
            let frame_end = meta_end + 2 + plen;
            if self.buf.len() < frame_end {
                return Ok(None);
            }
            let payload = self.buf[meta_end + 2..frame_end].to_vec();
            self.buf.drain(..frame_end);
            match status {
                3 => Ok(Some(XudpFrame::End { session_id })),
                4 => Ok(Some(XudpFrame::KeepAlive)),
                _ => Ok(Some(XudpFrame::Data {
                    session_id,
                    dest,
                    global_id,
                    payload,
                })),
            }
        } else {
            self.buf.drain(..meta_end);
            match status {
                3 => Ok(Some(XudpFrame::End { session_id })),
                4 => Ok(Some(XudpFrame::KeepAlive)),
                _ => Ok(Some(XudpFrame::KeepAlive)),
            }
        }
    }
}

fn parse_addr_port(data: &[u8]) -> io::Result<(Option<SocketAddr>, usize)> {
    if data.len() < 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP addr truncated"));
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let atype = data[2];
    match atype {
        1 => {
            if data.len() < 7 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP IPv4 truncated"));
            }
            let ip = Ipv4Addr::new(data[3], data[4], data[5], data[6]);
            Ok((Some(SocketAddr::V4(SocketAddrV4::new(ip, port))), 7))
        }
        3 => {
            if data.len() < 19 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP IPv6 truncated"));
            }
            let octets: [u8; 16] = data[3..19].try_into().unwrap();
            let ip = Ipv6Addr::from(octets);
            Ok((Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))), 19))
        }
        2 => {
            if data.len() < 4 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP domain truncated"));
            }
            let dlen = data[3] as usize;
            if data.len() < 4 + dlen {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP domain truncated"));
            }
            Ok((None, 4 + dlen))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown XUDP addr type {other}"),
        )),
    }
}

fn encode_xudp_reply(out: &mut Vec<u8>, session_id: [u8; 2], src: SocketAddr, payload: &[u8]) {
    let start = out.len();
    out.extend_from_slice(&[0, 0, session_id[0], session_id[1], 2, 1, 2]);
    out.extend_from_slice(&src.port().to_be_bytes());
    match src.ip() {
        IpAddr::V4(v4) => {
            out.push(vless::ADDR_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(vless::ADDR_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    let meta_len = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NatKey {
    Global([u8; 8]),
    Session([u8; 2]),
}

pub async fn handle_xudp_mux(
    mut r_reader: ServerTransportReader,
    mut r_writer: ServerTransportWriter,
    uuid: [u8; 16],
    flow: &str,
    initial_uplink: Vec<u8>,
    idle_timeout: Duration,
) -> io::Result<()> {
    let is_vision = is_vision_flow(flow);
    let state = Arc::new(Mutex::new(TrafficState::new(uuid)));
    let (reply_tx, mut reply_rx) = mpsc::channel::<([u8; 2], SocketAddr, Vec<u8>)>(512);

    let up_state = Arc::clone(&state);
    let uplink = async move {
        let mut decoder = XudpDecoder::new();
        let mut decoded = Vec::with_capacity(4096);
        let mut session_to_key: HashMap<[u8; 2], NatKey> = HashMap::new();
        let mut sockets: HashMap<NatKey, (Arc<UdpSocket>, SocketAddr, Arc<Mutex<[u8; 2]>>)> =
            HashMap::new();

        let process_bytes = |bytes: &[u8],
                             dec: &mut XudpDecoder,
                             st_arc: &Arc<Mutex<TrafficState>>,
                             decoded_buf: &mut Vec<u8>| {
            if is_vision {
                let mut st = st_arc.lock().unwrap();
                if st.uplink_within_padding || st.number_of_packet_to_filter > 0 {
                    process_uplink_chunk(bytes, &mut st, decoded_buf);
                    if !decoded_buf.is_empty() {
                        dec.push(decoded_buf);
                    }
                    return;
                }
            }
            dec.push(bytes);
        };

        if !initial_uplink.is_empty() {
            process_bytes(&initial_uplink, &mut decoder, &up_state, &mut decoded);
        }

        loop {
            while let Some(frame) = decoder.next_frame()? {
                match frame {
                    XudpFrame::KeepAlive => {}
                    XudpFrame::End { session_id } => {
                        if let Some(key) = session_to_key.remove(&session_id) {
                            let remove_sock = sockets
                                .get(&key)
                                .map(|(_, _, active_sid)| *active_sid.lock().unwrap() == session_id)
                                .unwrap_or(false);
                            if remove_sock {
                                sockets.remove(&key);
                            }
                        }
                    }
                    XudpFrame::Data {
                        session_id,
                        dest,
                        global_id,
                        payload,
                    } => {
                        let nat_key = match global_id {
                            Some(gid) => {
                                let k = NatKey::Global(gid);
                                session_to_key.insert(session_id, k);
                                k
                            }
                            None => *session_to_key
                                .entry(session_id)
                                .or_insert(NatKey::Session(session_id)),
                        };
                        let Some(dst) = dest.or_else(|| sockets.get(&nat_key).map(|(_, d, _)| *d))
                        else {
                            continue;
                        };
                        let sock = if let Some((existing, last_dst, active_sid)) =
                            sockets.get_mut(&nat_key)
                        {
                            *last_dst = dst;
                            *active_sid.lock().unwrap() = session_id;
                            Arc::clone(existing)
                        } else {
                            if sockets.len() >= MAX_UDP_TARGETS_PER_MUX {
                                continue;
                            }
                            let bind_addr = if dst.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                            let s = Arc::new(UdpSocket::bind(bind_addr).await?);
                            let active_sid = Arc::new(Mutex::new(session_id));
                            let recv_sid = Arc::clone(&active_sid);
                            let recv_s = Arc::clone(&s);
                            let tx = reply_tx.clone();
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 4096];
                                loop {
                                    match tokio::time::timeout(idle_timeout, recv_s.recv_from(&mut buf)).await {
                                        Ok(Ok((n, src))) => {
                                            let sid = *recv_sid.lock().unwrap();
                                            if tx.send((sid, src, buf[..n].to_vec())).await.is_err() {
                                                break;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                            });
                            sockets.insert(nat_key, (Arc::clone(&s), dst, active_sid));
                            s
                        };
                        let _ = sock.send_to(&payload, dst).await;
                    }
                }
            }

            let chunk = match tokio::time::timeout(idle_timeout, r_reader.read_record_bytes()).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            if chunk.is_empty() {
                break;
            }
            process_bytes(&chunk, &mut decoder, &up_state, &mut decoded);
        }

        Ok::<(), io::Error>(())
    };

    let down_state = Arc::clone(&state);
    let mut write_once_uuid = if is_vision { Some(uuid) } else { None };
    let downlink = async move {
        let mut frame_buf = Vec::with_capacity(4096);
        let mut out_buf = Vec::with_capacity(4096);
        let mut sent_header = false;
        let resp_hdr = vless::response_header();

        loop {
            let next = tokio::time::timeout(idle_timeout, reply_rx.recv()).await;
            let Some((sid, src, payload)) = (match next {
                Ok(v) => v,
                Err(_) => break,
            }) else {
                break;
            };

            frame_buf.clear();
            encode_xudp_reply(&mut frame_buf, sid, src, &payload);

            out_buf.clear();
            if !sent_header {
                out_buf.extend_from_slice(&resp_hdr);
                sent_header = true;
            }

            if is_vision {
                let mut st = down_state.lock().unwrap();
                if st.downlink_is_padding {
                    let _ = process_downlink_padding(
                        &frame_buf,
                        &mut st,
                        &mut write_once_uuid,
                        &mut out_buf,
                    );
                } else {
                    out_buf.extend_from_slice(&frame_buf);
                }
            } else {
                out_buf.extend_from_slice(&frame_buf);
            }
            r_writer.write_data(&out_buf).await?;
        }

        let _ = r_writer.shutdown().await;
        Ok::<(), io::Error>(())
    };

    tokio::select! {
        r = uplink => r,
        r = downlink => r,
    }
}

pub async fn handle_classic_udp(
    mut r_reader: ServerTransportReader,
    mut r_writer: ServerTransportWriter,
    target_host: String,
    target_port: u16,
    initial_uplink: Vec<u8>,
    idle_timeout: Duration,
) -> io::Result<()> {
    let target: SocketAddr = tokio::net::lookup_host((target_host.as_str(), target_port))
        .await?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "UDP target resolution failed"))?;
    let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    sock.connect(target).await?;

    let send_sock = Arc::clone(&sock);
    let uplink = async move {
        let mut buf = initial_uplink;
        loop {
            while buf.len() >= 2 {
                let plen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                if buf.len() < 2 + plen {
                    break;
                }
                let _ = send_sock.send(&buf[2..2 + plen]).await;
                buf.drain(..2 + plen);
            }
            let chunk = match tokio::time::timeout(idle_timeout, r_reader.read_record_bytes()).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            if chunk.is_empty() {
                break;
            }
            buf.extend_from_slice(&chunk);
        }
        Ok::<(), io::Error>(())
    };

    let downlink = async move {
        let mut recv_buf = vec![0u8; 4096];
        let mut out = Vec::with_capacity(4096);
        let mut sent_header = false;
        let resp_hdr = vless::response_header();

        loop {
            let n = match tokio::time::timeout(idle_timeout, sock.recv(&mut recv_buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            out.clear();
            if !sent_header {
                out.extend_from_slice(&resp_hdr);
                sent_header = true;
            }
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out.extend_from_slice(&recv_buf[..n]);
            r_writer.write_data(&out).await?;
        }
        let _ = r_writer.shutdown().await;
        Ok::<(), io::Error>(())
    };

    tokio::select! {
        r = uplink => r,
        r = downlink => r,
    }
}
