use crate::config::{decode_b64_flexible, ServerFileConfig};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub fn cache_path_for(config_path: &Path) -> PathBuf {
    config_path.with_file_name("sub_cache.txt")
}

pub fn build_subscription_payload(cfg: &ServerFileConfig, config_path: &Path) -> String {
    let mut seen = HashSet::new();
    let mut links = Vec::new();

    let own = cfg.build_vless_uri();
    if seen.insert(own.clone()) {
        links.push(own);
    }

    for link in &cfg.subscription.external_links {
        let trimmed = link.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            links.push(trimmed.to_string());
        }
    }

    let cache_path = cache_path_for(config_path);
    if let Ok(content) = fs::read_to_string(&cache_path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                links.push(trimmed.to_string());
            }
        }
    }

    STANDARD.encode(links.join("\n"))
}

fn decode_sub_links(raw: &str) -> Vec<String> {
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else if let Ok(bytes) = decode_b64_flexible(raw) {
        String::from_utf8(bytes).unwrap_or_default()
    } else {
        String::new()
    };
    candidate
        .lines()
        .map(str::trim)
        .filter(|l| {
            l.starts_with("vless://")
                || l.starts_with("vmess://")
                || l.starts_with("trojan://")
                || l.starts_with("ss://")
                || l.starts_with("hysteria2://")
        })
        .map(ToOwned::to_owned)
        .collect()
}

pub fn sync_external_subscriptions(
    cfg: &ServerFileConfig,
    config_path: &Path,
) -> Result<usize, String> {
    if cfg.subscription.external_sub_urls.is_empty() {
        return Ok(0);
    }
    let mut seen = HashSet::new();
    let mut collected = Vec::new();

    for url in &cfg.subscription.external_sub_urls {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            continue;
        }
        let output = Command::new("curl")
            .args(["-fsSL", "--connect-timeout", "8", "--max-time", "20", trimmed])
            .output()
            .map_err(|e| format!("failed to run curl for '{trimmed}': {e}"))?;
        if !output.status.success() {
            eprintln!("warning: subscription fetch failed for {trimmed}");
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        for link in decode_sub_links(&text) {
            if seen.insert(link.clone()) {
                collected.push(link);
            }
        }
    }

    let cache_path = cache_path_for(config_path);
    let tmp = cache_path.with_file_name(".sub_cache.tmp");
    fs::write(&tmp, collected.join("\n"))
        .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &cache_path)
        .map_err(|e| format!("failed to move {}: {e}", cache_path.display()))?;
    Ok(collected.len())
}

async fn handle_sub_conn(mut stream: TcpStream, expected_path: Arc<str>, body: Arc<str>) {
    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return, // Silent drop on timeout/EOF
    };

    let req = match std::str::from_utf8(&buf[..n]) {
        Ok(s) => s,
        Err(_) => return,
    };
    let Some(first_line) = req.lines().next() else {
        return;
    };
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    // Strict silent drop: never emit 404/403 pages to scanners
    if method != "GET" || path != expected_path.as_ref() {
        return;
    }

    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body.as_ref()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

pub async fn run_sub_server(
    listen: SocketAddr,
    token: String,
    payload: String,
    duration: Option<Duration>,
) -> io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    let expected_path: Arc<str> = Arc::from(format!("/{token}"));
    let body: Arc<str> = Arc::from(payload);

    eprintln!(
        "mini-reality subscription listening on http://{}{}",
        listen, expected_path
    );

    let sleep_fut = async {
        match duration {
            Some(d) => tokio::time::sleep(d).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(sleep_fut);

    loop {
        tokio::select! {
            _ = &mut sleep_fut => {
                eprintln!("mini-reality subscription server stopped");
                break;
            }
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    let ep = Arc::clone(&expected_path);
                    let b = Arc::clone(&body);
                    tokio::spawn(async move {
                        handle_sub_conn(stream, ep, b).await;
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_plain_and_base64_subs() {
        let plain = "vless://a@1.2.3.4:443#A\nhttps://ignored\nvmess://xyz\n";
        assert_eq!(decode_sub_links(plain).len(), 2);
        let b64 = STANDARD.encode(plain);
        assert_eq!(decode_sub_links(&b64).len(), 2);
    }
}
