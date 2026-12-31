mod blake3_raw;
mod config;
mod limiter;
mod reality;
mod sni_scan;
mod sub;
mod tls_crypto;
mod udp;
mod vision;
mod vless;
mod vless_enc;

use config::{
    generate_hex, generate_mldsa65_keypair, generate_uuid_v4, generate_x25519_keypair,
    RuntimeConfig, ServerFileConfig, DEFAULT_CONFIG_PATH,
};
use limiter::IpLimiter;
use reality::{accept_reality_or_fallback, relay_fallback, AcceptOutcome};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::env;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use vless::VlessTarget;
use vless_enc::{ServerTransportReader, ServerTransportWriter, ServerVlessEncStream};

enum Command {
    Run {
        config_path: PathBuf,
        override_listen: Option<String>,
        override_public_ip: Option<String>,
        override_sni: Option<String>,
        no_pqv: bool,
        vless_enc: Option<String>,
    },
    Keygen,
    ShowLink {
        config_path: PathBuf,
    },
    RescanSni {
        config_path: PathBuf,
    },
    AddLink {
        config_path: PathBuf,
        link: String,
    },
    Sync {
        config_path: PathBuf,
    },
    SubUrl {
        config_path: PathBuf,
    },
    ServeSub {
        config_path: PathBuf,
        duration_secs: u64,
    },
}

fn print_usage() {
    eprintln!(
        "mini-reality {}\n\
         Usage:\n  \
           mini-reality [run] [-c <config.toml>] [--listen <addr:port>] [--public-ip <ip>] [--sni <domain>] [--no-pqv] [--vless-enc <x25519|mlkem768>]\n  \
           mini-reality keygen\n  \
           mini-reality show-link [-c <config.toml>]\n  \
           mini-reality rescan-sni [-c <config.toml>]\n  \
           mini-reality add <LINK> [-c <config.toml>]\n  \
           mini-reality sync [-c <config.toml>]\n  \
           mini-reality sub-url [-c <config.toml>]\n  \
           mini-reality serve-sub [--duration <secs>] [-c <config.toml>]\n  \
           mini-reality [-h] [-v]",
        env!("CARGO_PKG_VERSION")
    );
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, i32> {
    args.next().ok_or_else(|| {
        eprintln!("missing value after {flag}");
        2
    })
}

fn parse_args() -> Result<Command, i32> {
    let mut args = env::args().skip(1).peekable();
    let sub = match args.peek().map(|s| s.as_str()) {
        Some("run") => {
            args.next();
            "run"
        }
        Some("keygen") => {
            args.next();
            "keygen"
        }
        Some("show-link") => {
            args.next();
            "show-link"
        }
        Some("rescan-sni") => {
            args.next();
            "rescan-sni"
        }
        Some("add") => {
            args.next();
            "add"
        }
        Some("sync") => {
            args.next();
            "sync"
        }
        Some("sub-url") => {
            args.next();
            "sub-url"
        }
        Some("serve-sub") => {
            args.next();
            "serve-sub"
        }
        Some("-h") | Some("--help") => {
            print_usage();
            return Err(0);
        }
        Some("-v") | Some("--version") => {
            println!("mini-reality {}", env!("CARGO_PKG_VERSION"));
            return Err(0);
        }
        _ => "run",
    };

    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut override_listen = None;
    let mut override_public_ip = None;
    let mut override_sni = None;
    let mut no_pqv = false;
    let mut vless_enc: Option<String> = None;
    let mut add_link: Option<String> = None;
    let mut duration_secs: u64 = 60;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => config_path = PathBuf::from(next_arg(&mut args, &arg)?),
            "--listen" => override_listen = Some(next_arg(&mut args, &arg)?),
            "--public-ip" => override_public_ip = Some(next_arg(&mut args, &arg)?),
            "--sni" => override_sni = Some(next_arg(&mut args, &arg)?),
            "--no-pqv" => no_pqv = true,
            "--vless-enc" => vless_enc = Some(next_arg(&mut args, &arg)?),
            "--duration" => {
                let v = next_arg(&mut args, &arg)?;
                duration_secs = v.parse().map_err(|_| {
                    eprintln!("invalid --duration: {v}");
                    2
                })?;
            }
            "-h" | "--help" => {
                print_usage();
                return Err(0);
            }
            "-v" | "--version" => {
                println!("mini-reality {}", env!("CARGO_PKG_VERSION"));
                return Err(0);
            }
            pos if sub == "add" && !pos.starts_with('-') && add_link.is_none() => {
                add_link = Some(pos.to_string());
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_usage();
                return Err(2);
            }
        }
    }

    Ok(match sub {
        "run" => Command::Run {
            config_path,
            override_listen,
            override_public_ip,
            override_sni,
            no_pqv,
            vless_enc,
        },
        "keygen" => Command::Keygen,
        "show-link" => Command::ShowLink { config_path },
        "rescan-sni" => Command::RescanSni { config_path },
        "add" => Command::AddLink {
            config_path,
            link: add_link.ok_or_else(|| {
                eprintln!("Usage: mini-reality add <LINK> [-c <config.toml>]");
                2
            })?,
        },
        "sync" => Command::Sync { config_path },
        "sub-url" => Command::SubUrl { config_path },
        "serve-sub" => Command::ServeSub {
            config_path,
            duration_secs,
        },
        _ => unreachable!(),
    })
}

fn create_high_perf_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    let _ = sock.set_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock.set_tcp_keepalive(&keepalive);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    TcpListener::from_std(sock.into())
}

async fn auto_init_config(
    config_path: &Path,
    override_listen: Option<String>,
    override_public_ip: Option<String>,
    override_sni: Option<String>,
    no_pqv: bool,
    vless_enc: Option<String>,
) -> Result<ServerFileConfig, String> {
    let public_ip = match override_public_ip {
        Some(ip) => ip,
        None => match sni_scan::detect_public_ipv4().await {
            Ok(ip) => ip.to_string(),
            Err(e) => return Err(e),
        },
    };

    let sni = match override_sni {
        Some(s) => s,
        None => {
            let ip_v4 = public_ip
                .parse()
                .map_err(|_| format!("invalid public IPv4 '{public_ip}' for SNI scan"))?;
            eprintln!("scanning /24 subnet around {ip_v4} for low-profile TLS 1.3 + h2 SNI...");
            match sni_scan::scan_subnet_best_sni(ip_v4).await {
                Some(best) => {
                    eprintln!("selected SNI: {} ({}:443, rtt={}ms)", best.domain, best.ip, best.rtt_ms);
                    best.domain
                }
                None => {
                    return Err(
                        "no suitable low-profile SNI found in same /24 subnet (specify --sni <domain>)".to_string(),
                    );
                }
            }
        }
    };

    let listen = override_listen.unwrap_or_else(|| "0.0.0.0:443".to_string());
    let cfg = ServerFileConfig::generate_new(
        listen,
        public_ip,
        sni,
        !no_pqv,
        vless_enc.as_deref(),
    )?;
    cfg.save_atomic(config_path)?;
    eprintln!("initialized config at {}", config_path.display());
    println!("{}", cfg.build_vless_uri());
    Ok(cfg)
}

async fn handle_client(
    stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<RuntimeConfig>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let local_addr = stream.local_addr().unwrap_or(config.listen);
    let fallback_idle = Duration::from_secs(config.fallback_idle_timeout_secs);
    let idle_timeout = Duration::from_secs(config.idle_timeout_secs);
    let udp_timeout = Duration::from_secs(config.udp_timeout_secs);

    let reality = match accept_reality_or_fallback(stream, &config).await? {
        AcceptOutcome::Authenticated(r) => r,
        AcceptOutcome::Fallback {
            client,
            initial_bytes,
        } => {
            return relay_fallback(
                client,
                initial_bytes,
                &config.dest,
                peer_addr,
                local_addr,
                config.xver,
                fallback_idle,
            )
            .await;
        }
    };

    let (mut r_reader, r_writer) = if let Some(ref vless_dec) = config.vless_dec {
        let enc = tokio::time::timeout(
            Duration::from_secs(config.handshake_timeout_secs),
            ServerVlessEncStream::accept(reality, Arc::clone(vless_dec)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VLESS encryption handshake timeout"))??;
        let (r, w) = enc.into_split();
        (
            ServerTransportReader::Encrypted(r),
            ServerTransportWriter::Encrypted(w),
        )
    } else {
        let (r, w) = reality.into_split();
        (ServerTransportReader::Plain(r), ServerTransportWriter::Plain(w))
    };
    let req = tokio::time::timeout(
        Duration::from_secs(config.handshake_timeout_secs),
        vless::read_request_header(&mut r_reader, &config.uuids),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VLESS header timeout"))??;

    match req.target {
        VlessTarget::Tcp(host, port) => {
            let remote = tokio::time::timeout(
                Duration::from_secs(10),
                TcpStream::connect((host.as_str(), port)),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "outbound connect timeout"))??;
            vision::proxy_tcp_vision(
                r_reader,
                r_writer,
                remote,
                req.uuid,
                &req.flow,
                req.remainder,
                idle_timeout,
            )
            .await
        }
        VlessTarget::Udp(host, port) => {
            udp::handle_classic_udp(r_reader, r_writer, host, port, req.remainder, udp_timeout).await
        }
        VlessTarget::Mux => {
            udp::handle_xudp_mux(r_reader, r_writer, req.uuid, &req.flow, req.remainder, udp_timeout)
                .await
        }
    }
}

async fn run_server(
    file_cfg: ServerFileConfig,
    rt_cfg: Arc<RuntimeConfig>,
    config_path: PathBuf,
) -> io::Result<()> {
    let listener = create_high_perf_listener(rt_cfg.listen)?;
    let limiter = IpLimiter::new(rt_cfg.max_conn_per_ip, rt_cfg.max_rate_per_ip);

    eprintln!(
        "mini-reality listening on {}, snis={}, sids={}, dest={}, pqv={}, vless_enc={}, xver={}, workers={}, max_conn_per_ip={}",
        rt_cfg.listen,
        rt_cfg.server_names.len(),
        rt_cfg.short_ids.len(),
        rt_cfg.dest,
        rt_cfg.mldsa65_verify.is_some(),
        rt_cfg.vless_dec.is_some(),
        rt_cfg.xver,
        file_cfg.resolved_workers(),
        rt_cfg.max_conn_per_ip,
    );

    if file_cfg.subscription.enabled {
        let sub_addr: SocketAddr = file_cfg
            .subscription
            .listen
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid subscription.listen: {e}")))?;
        let payload = sub::build_subscription_payload(&file_cfg, &config_path);
        let token = file_cfg.subscription.token.clone();
        tokio::spawn(async move {
            if let Err(e) = sub::run_sub_server(sub_addr, token, payload, None).await {
                eprintln!("subscription server error: {e}");
            }
        });
    }

    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    };
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                eprintln!("mini-reality shutting down");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Some(guard) = limiter.try_acquire(peer.ip()) else {
                            drop(stream);
                            continue;
                        };
                        let cfg = Arc::clone(&rt_cfg);
                        tokio::spawn(async move {
                            let _guard = guard;
                            if let Err(err) = handle_client(stream, peer, cfg).await {
                                if !matches!(
                                    err.kind(),
                                    io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::BrokenPipe
                                        | io::ErrorKind::UnexpectedEof
                                ) {
                                    eprintln!("conn {peer} error: {err}");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }

    Ok(())
}

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn main() {
    let cmd = match parse_args() {
        Ok(c) => c,
        Err(code) => std::process::exit(code),
    };

    match cmd {
        Command::Keygen => {
            let uuid = generate_uuid_v4();
            let sid = generate_hex(4);
            let (x_priv, x_pub) = generate_x25519_keypair();
            let (mldsa_seed, mldsa_verify) = generate_mldsa65_keypair();
            let (dec_x, enc_x) = vless_enc::generate_vless_enc_pair("native", false, 600);
            let (dec_m, enc_m) = vless_enc::generate_vless_enc_pair("native", true, 600);
            println!("uuid = \"{uuid}\"");
            println!("short_id = \"{sid}\"");
            println!("private_key = \"{x_priv}\"");
            println!("public_key = \"{x_pub}\"");
            println!("mldsa65_seed = \"{mldsa_seed}\"");
            println!("mldsa65_verify = \"{mldsa_verify}\"");
            println!("\n# VLESS Encryption (X25519, 0-RTT 600s):");
            println!("decryption_x25519 = \"{dec_x}\"");
            println!("encryption_x25519 = \"{enc_x}\"");
            println!("\n# VLESS Encryption (ML-KEM-768, 0-RTT 600s):");
            println!("decryption_mlkem768 = \"{dec_m}\"");
            println!("encryption_mlkem768 = \"{enc_m}\"");
        }
        Command::ShowLink { config_path } => {
            let cfg = ServerFileConfig::load_file(&config_path).unwrap_or_else(|e| die(&e));
            println!("{}", cfg.build_vless_uri());
        }
        Command::SubUrl { config_path } => {
            let cfg = ServerFileConfig::load_file(&config_path).unwrap_or_else(|e| die(&e));
            println!("{}", cfg.sub_url());
        }
        Command::AddLink { config_path, link } => {
            let mut cfg = ServerFileConfig::load_file(&config_path).unwrap_or_else(|e| die(&e));
            let trimmed = link.trim().to_string();
            if trimmed.is_empty() {
                die("link must not be empty");
            }
            if !cfg.subscription.external_links.contains(&trimmed) {
                cfg.subscription.external_links.push(trimmed);
                cfg.save_atomic(&config_path).unwrap_or_else(|e| die(&e));
                println!("Added external link (total={})", cfg.subscription.external_links.len());
            } else {
                println!("Link already present");
            }
        }
        Command::Sync { config_path } => {
            let cfg = ServerFileConfig::load_file(&config_path).unwrap_or_else(|e| die(&e));
            let count = sub::sync_external_subscriptions(&cfg, &config_path).unwrap_or_else(|e| die(&e));
            println!("Synced {count} external subscription links");
        }
        Command::RescanSni { config_path } => {
            let mut cfg = ServerFileConfig::load_file(&config_path).unwrap_or_else(|e| die(&e));
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime");
            let ip_v4 = rt.block_on(async {
                if !cfg.server.public_ip.trim().is_empty() {
                    cfg.server
                        .public_ip
                        .trim()
                        .parse()
                        .map_err(|_| format!("invalid public_ip '{}'", cfg.server.public_ip))
                } else {
                    sni_scan::detect_public_ipv4().await
                }
            }).unwrap_or_else(|e| die(&e));
            let best = rt
                .block_on(sni_scan::scan_subnet_best_sni(ip_v4))
                .unwrap_or_else(|| die("no suitable low-profile SNI found in same /24 subnet"));
            cfg.reality.sni = best.domain.clone();
            cfg.reality.dest = format!("{}:443", best.domain);
            cfg.save_atomic(&config_path).unwrap_or_else(|e| die(&e));
            println!("Updated SNI to {} ({}:443, rtt={}ms). Restart service to apply.", best.domain, best.ip, best.rtt_ms);
        }
        Command::ServeSub {
            config_path,
            duration_secs,
        } => {
            let cfg = ServerFileConfig::load_file(&config_path).unwrap_or_else(|e| die(&e));
            let listen: SocketAddr = cfg
                .subscription
                .listen
                .parse()
                .unwrap_or_else(|e| die(&format!("invalid subscription.listen: {e}")));
            let payload = sub::build_subscription_payload(&cfg, &config_path);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("tokio runtime");
            println!("Subscription URL: {}", cfg.sub_url());
            if let Err(e) = rt.block_on(sub::run_sub_server(
                listen,
                cfg.subscription.token,
                payload,
                Some(Duration::from_secs(duration_secs.max(1))),
            )) {
                die(&format!("serve-sub error: {e}"));
            }
        }
        Command::Run {
            config_path,
            override_listen,
            override_public_ip,
            override_sni,
            no_pqv,
            vless_enc,
        } => {
            let file_cfg = if config_path.is_file() {
                ServerFileConfig::load_file(&config_path).unwrap_or_else(|e| die(&e))
            } else {
                let init_rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("tokio runtime");
                init_rt
                    .block_on(auto_init_config(
                        &config_path,
                        override_listen,
                        override_public_ip,
                        override_sni,
                        no_pqv,
                        vless_enc,
                    ))
                    .unwrap_or_else(|e| die(&format!("auto-init failed: {e}")))
            };

            let rt_cfg = Arc::new(file_cfg.to_runtime().unwrap_or_else(|e| die(&e)));
            let workers = file_cfg.resolved_workers();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .thread_stack_size(2 * 1024 * 1024)
                .enable_all()
                .build()
                .expect("tokio runtime");
            if let Err(e) = rt.block_on(run_server(file_cfg, rt_cfg, config_path)) {
                die(&format!("fatal error: {e}"));
            }
        }
    }
}
