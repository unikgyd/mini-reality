# mini-reality

[English](README.md) | **[简体中文](README_zh.md)**

> **Companion Client**: Pairs natively with **[`mini-vless`](https://github.com/unikgyd/mini-vless)** (ultra-lightweight pure-Rust OpenWrt router client) and is wire-compatible with Xray-core, v2rayN, Shadowrocket, and Mihomo/sing-box.
>
> ```text
> 1. Deploy mini-reality on VPS  ──▶  /usr/local/bin/mini-reality show-link -c /etc/mini-reality/config.toml
> 2. Import URI into mini-vless  ──▶  /etc/init.d/mini-vless import /tmp/uri.txt --use
> 3. Verify from OpenWrt router  ──▶  /etc/init.d/mini-vless check
> ```

A high-performance, zero-bloat pure-Rust **VLESS + REALITY (Post-Quantum `X25519MLKEM768` + optional `ML-DSA-65 pqv` + VLESS PQ Encryption) + `xtls-rprx-vision` + XUDP** server built specifically for **`x86_64`** (e.g., GCP, AWS x86) and **`aarch64`** (e.g., Oracle Cloud ARM, AWS Graviton) Linux servers.

---

## Measured Performance & Footprint

| Metric | `x86_64-unknown-linux-musl` | `aarch64-unknown-linux-musl` |
| :--- | :---: | :---: |
| **Static Binary** | **1.7 MiB** (`+aes,+sse4.2,+pclmulqdq`) | **1.5 MiB** (`+aes,+sha2,+neon`) |
| **Steady `VmRSS`** *(post PQ REALITY + VLESS-Enc + Vision)* | **~2.1–2.3 MiB** | **~2.1–2.3 MiB** |
| **Heap (`RssAnon`)** | **~590 KiB** | **~590 KiB** |
| **Runtime Model** | Full-core Tokio (`workers = 0`), `SO_REUSEPORT`, backlog `4096`, 64 KiB buffers, `AES-128-GCM` preferred | Same |

---

## AI Agent Deployment Playbook

Follow these steps verbatim to deploy `mini-reality` on an `x86_64` or `aarch64` Linux VPS (Ubuntu/Debian recommended).

### Step A — Pre-flight Checks (on VPS)

```sh
uname -m
ss -tlnp | grep ':443 ' || echo "port 443 free"
which ufw iptables netfilter-persistent || true
sudo ufw status 2>/dev/null || true
sudo iptables -L INPUT -n --line-numbers 2>/dev/null | head -n 30 || true
```

> **Oracle Cloud Ubuntu note**: Default images include a `REJECT` rule in the `iptables INPUT` chain that blocks port `443` even if your VCN Security List allows it. Always inspect `iptables -L INPUT -n --line-numbers`.

### Step B — Download & Verify Latest Release Binary

Map `uname -m` to [`unikgyd/mini-reality` Releases](https://github.com/unikgyd/mini-reality/releases/latest):

| `uname -m` | Release Asset Suffix | Target Cloud Instances |
| :--- | :--- | :--- |
| `x86_64` | `x86_64-musl.tar.gz` | GCP, AWS x86, standard VPS |
| `aarch64` | `aarch64-musl.tar.gz` | Oracle Cloud ARM, AWS Graviton |

```sh
case "$(uname -m)" in
  x86_64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *) echo "Unsupported arch: $(uname -m)"; exit 1 ;;
esac

TAG=$(curl -fsSL https://api.github.com/repos/unikgyd/mini-reality/releases/latest \
  | grep -m1 '"tag_name"' | cut -d'"' -f4)
TAR="mini-reality-${TAG}-${ARCH}-musl.tar.gz"

mkdir -p /tmp/mr-install && cd /tmp/mr-install
curl -fsSL -O "https://github.com/unikgyd/mini-reality/releases/download/${TAG}/${TAR}"
curl -fsSL -O "https://github.com/unikgyd/mini-reality/releases/download/${TAG}/SHA256SUMS.txt"
grep " ${TAR}$" SHA256SUMS.txt | sha256sum -c -
tar -xzf "$TAR"
```

### Step C — Install Binary, BBR Sysctl & Systemd Unit

```sh
DIR="${TAR%-musl.tar.gz}"
sudo install -m 755 "/tmp/mr-install/${DIR}/mini-reality" /usr/local/bin/mini-reality
sudo cp "/tmp/mr-install/${DIR}/deploy/99-reality.conf" /etc/sysctl.d/99-reality.conf
sudo sysctl --system
sudo cp "/tmp/mr-install/${DIR}/deploy/mini-reality.service" /etc/systemd/system/mini-reality.service
sudo mkdir -p /etc/mini-reality
rm -rf /tmp/mr-install
```

### Step D — Deterministic First-Time Initialization

Choose either **Standard PQ REALITY** (X25519 + ML-DSA-65 `pqv`) or **Double-PQ** (`--vless-enc x25519` or `--vless-enc mlkem768`, recommended when pairing with [`mini-vless`](https://github.com/unikgyd/mini-vless)):

```sh
# Recommended for mini-vless pairing: auto-generates keys, scans same /24 for low-profile SNI, enables VLESS-Enc
EXTRA_FLAGS="--vless-enc x25519"   # Or "" for encryption=none, or "--vless-enc mlkem768"
# Optional fallback if same /24 scan finds no non-big-tech TLS 1.3 + h2 neighbor:
# EXTRA_FLAGS="${EXTRA_FLAGS} --sni your-lowprofile-domain.com"

sudo /usr/local/bin/mini-reality run -c /etc/mini-reality/config.toml $EXTRA_FLAGS &
INIT_PID=$!
for _ in $(seq 1 30); do [ -s /etc/mini-reality/config.toml ] && break; sleep 1; done
sudo kill "$INIT_PID" 2>/dev/null || true
wait "$INIT_PID" 2>/dev/null || true

sudo systemctl daemon-reload
sudo systemctl enable --now mini-reality
```

### Step E — Open Firewall `443/tcp`

```sh
# If using ufw:
if command -v ufw >/dev/null 2>&1 && sudo ufw status | grep -q "Status: active"; then
  sudo ufw allow 443/tcp
fi

# If Oracle Cloud Ubuntu iptables has a REJECT rule in INPUT:
# Insert ACCEPT rule before the REJECT line (adjust line number if needed) and persist:
# sudo iptables -I INPUT <LINE_NUM> -p tcp --dport 443 -m state --state NEW -j ACCEPT
# sudo netfilter-persistent save
```

Also ensure the cloud provider's external firewall (GCP VPC Firewall Rule / Oracle VCN Security List / AWS Security Group) permits inbound **`TCP 443`**.

### Step F — Verification Checklist & Handoff to `mini-vless`

```sh
# 1. Service & listener
sudo systemctl is-active mini-reality
sudo ss -tlnp | grep ':443 '

# 2. Byte-for-byte fallback verification (should return upstream site HTTP headers)
SNI=$(sudo awk -F'"' '/^sni =/{print $2}' /etc/mini-reality/config.toml)
curl -skI --max-time 8 --resolve "${SNI}:443:127.0.0.1" "https://${SNI}/" | head -n 5

# 3. Memory footprint
grep -E '^(VmRSS|RssAnon|VmHWM|Threads):' /proc/$(pidof mini-reality)/status

# 4. Export client URI (pass ONLY this output to the user / mini-vless /tmp/uri.txt)
sudo /usr/local/bin/mini-reality show-link -c /etc/mini-reality/config.toml
```

### Step G — Guardrails / Pitfalls for AI Agents

- **NEVER print, commit, or share `private_key`, `mldsa65_seed`, `decryption`, or `subscription.token`** — only export the output of `mini-reality show-link`.
- **NEVER manually choose big-tech/CDN SNIs** (`google`, `gstatic`, `googleapis`, `amazon`, `aws`, `cloudfront`, `microsoft`, `azure`, `apple`, `icloud`, `cloudflare`, `akamai`, `fastly`, `qq`, `weixin`, `alibaba`, `aliyun`). Let the built-in `/24` scanner choose, or pick a genuine low-profile TLS 1.3 + `h2` site.
- **Oracle Cloud ARM**: ALWAYS check `iptables -L INPUT -n --line-numbers` before diagnosing timeout issues.
- **Subscription exposure**: Prefer one-shot `mini-reality serve-sub --duration 60` over leaving `subscription.enabled = true` permanently open.
- **Keep `config.toml` permissions at `0600`** (enforced automatically by `save_atomic`).

---

## Supported REALITY + VLESS Feature Matrix

- **Post-Quantum REALITY**:
  - `X25519MLKEM768` (`0x11EC`) hybrid + `X25519` fallback.
  - Optional `ML-DSA-65 (pqv)` certificate extension signature (`fips204`).
  - Dynamic UTCTime temporary leaf certificate validity (`now - 1d .. now + 7d`).
  - Multi-record fragmented `ClientHello` reassembly (preserving exact wire bytes for fallback).
- **VLESS Post-Quantum Encryption (`mlkem768x25519plus`)**:
  - Supports `X25519` (32B secret) and `ML-KEM-768` (64B deterministic seed).
  - Modes: `native`, `xorpub`, `random`.
  - Handshake: `1rtt` and `0rtt` (bounded ticket cache + automatic AEAD rekey).
  - `show-link` automatically derives the matching client `encryption=` public parameter from server `decryption=`.
- **Vision & UDP**:
  - `xtls-rprx-vision` and `xtls-rprx-vision-udp443` with 64 KiB buffers & Direct Copy (penetrates VLESS-Enc AEAD while keeping outer REALITY & optional `XorState`).
  - `XUDP` (`CMD_MUX`) with **`global_id` Full-Cone NAT** socket reuse, plus classic `CMD_UDP`.
  - TLS 1.3 `KeyUpdate` post-handshake traffic key rotation.
- **REALITY Hardening & Routing**:
  - Multi-SNI `server_names` (exact match + `*.domain.com` wildcard).
  - Multi-`short_ids` (constant-time matching) and multi-UUID `uuids`.
  - Bounded `ReplayCache` (replays silently fall back to `dest`).
  - `min_client_ver` / `max_client_ver` version enforcement and `spider_x` (`&spx=`) export.
  - Byte-for-byte fallback with optional `xver` (`0` = off, `1` = PROXY Protocol v1, `2` = PROXY Protocol v2).
  - 64-shard per-IP concurrency + token-bucket rate limiter.
  - Built-in same-`/24` low-profile TLS 1.3 + `h2` SNI scanner with 17 big-tech/CDN blacklist filters.
  - Optional zero-framework bare HTTP/1.1 subscription center on a random high port + 32-hex token (silent TCP drop on mismatch).

---

## Configuration Template (`/etc/mini-reality/config.toml`)

```toml
[server]
listen = "0.0.0.0:443"
public_ip = "YOUR_SERVER_IP"
workers = 0                      # 0 = all CPU cores
max_conn_per_ip = 128
max_rate_per_ip = 60
fallback_idle_timeout_secs = 45
handshake_timeout_secs = 5
idle_timeout_secs = 300
udp_timeout_secs = 60
max_time_diff_secs = 120

[reality]
uuid = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx"
uuids = []                       # Optional additional client UUIDs
private_key = "base64url_32B"
public_key = "base64url_32B"
short_id = "a1b2c3d4"
short_ids = []                   # Optional additional short IDs
sni = "lowprofile.example.org"
server_names = []                # Optional extra SNIs or "*.example.org"
dest = "lowprofile.example.org:443"
min_client_ver = ""              # e.g. "26.0.0"
max_client_ver = ""
xver = 0                         # 0 = off, 1 = PROXY v1, 2 = PROXY v2
spider_x = ""                    # Exported as &spx=... in show-link
decryption = "none"              # Or "mlkem768x25519plus.<native|xorpub|random>.<600s|0s>.<key>"
mldsa65_seed = ""                # Auto-generated when pqv enabled
mldsa65_verify = ""

[subscription]
enabled = false
listen = "0.0.0.0:45892"
domain = ""
token = "32_chars_random_hex"
external_links = []
external_sub_urls = []
```

---

## CLI Reference

```text
mini-reality [run] [-c <config.toml>] [--listen <addr:port>] [--public-ip <ip>] [--sni <domain>] [--no-pqv] [--vless-enc <x25519|mlkem768>]
mini-reality keygen
mini-reality show-link [-c <config.toml>]
mini-reality rescan-sni [-c <config.toml>]
mini-reality add <LINK> [-c <config.toml>]
mini-reality sync [-c <config.toml>]
mini-reality sub-url [-c <config.toml>]
mini-reality serve-sub [--duration <secs>] [-c <config.toml>]
```

---

## Build From Source

```sh
# x86_64 (GCP / AWS x86)
RUSTFLAGS="-C target-feature=+crt-static,+aes,+sse4.2,+pclmulqdq" \
  cargo build --release --target x86_64-unknown-linux-musl

# aarch64 (Oracle Cloud ARM / AWS Graviton)
RUSTFLAGS="-C target-feature=+crt-static,+aes,+sha2,+neon -C link-self-contained=yes -C linker=rust-lld" \
  cargo build --release --target aarch64-unknown-linux-musl
```

---

## License

[MIT](LICENSE)
