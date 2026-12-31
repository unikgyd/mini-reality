# mini-reality

**[English](README.md)** | 简体中文

> **配套客户端**：原生搭配 **[`mini-vless`](https://github.com/unikgyd/mini-vless)**（极简纯 Rust OpenWrt 软/硬路由客户端），同时兼容 Xray-core、v2rayN、Shadowrocket、Mihomo/sing-box。
>
> ```text
> 1. 云服务器部署 mini-reality  ──▶  /usr/local/bin/mini-reality show-link -c /etc/mini-reality/config.toml
> 2. 路由器导入节点链接         ──▶  /etc/init.d/mini-vless import /tmp/uri.txt --use
> 3. 在 OpenWrt 一键测活        ──▶  /etc/init.d/mini-vless check
> ```

专为 **`x86_64`**（如 GCP / AWS x86）和 **`aarch64`**（如甲骨文 ARM / AWS Graviton）Linux 云服务器打造的极致性能、零面板纯 Rust **VLESS + REALITY（`X25519MLKEM768` + 可选 `ML-DSA-65 pqv` + VLESS 后量子加密）+ `xtls-rprx-vision` + XUDP** 服务端。

---

## 实测体积与性能模型

| 指标 | `x86_64-unknown-linux-musl` | `aarch64-unknown-linux-musl` |
| :--- | :---: | :---: |
| **静态二进制体积** | **1.7 MiB**（`+aes,+sse4.2,+pclmulqdq`） | **1.5 MiB**（`+aes,+sha2,+neon`） |
| **常驻物理内存 (`VmRSS`)** *(PQ REALITY + VLESS-Enc + Vision 握手后)* | **~2.1–2.3 MiB** | **~2.1–2.3 MiB** |
| **独占堆 (`RssAnon`)** | **~590 KiB** | **~590 KiB** |
| **运行模型** | 全核 Tokio（`workers = 0`）、`SO_REUSEPORT`、backlog `4096`、64 KiB 大缓冲、优先 `AES-128-GCM` | 同左 |

---

## AI Agent 部署手册

以下步骤专为 AI Agent / 自动化脚本编写，按顺序在 `x86_64` 或 `aarch64` Linux VPS（推荐 Ubuntu / Debian）上执行即可。

### Step A — 环境与防火墙预检（在 VPS 上执行）

```sh
uname -m
ss -tlnp | grep ':443 ' || echo "port 443 free"
which ufw iptables netfilter-persistent || true
sudo ufw status 2>/dev/null || true
sudo iptables -L INPUT -n --line-numbers 2>/dev/null | head -n 30 || true
```

> **甲骨文云（Oracle Cloud）Ubuntu 必看**：默认镜像的 `iptables INPUT` 链内置了一条 `REJECT` 规则，即便 VCN 安全列表放行了 `443`，也会在系统层直接拦截！务必先看 `iptables -L INPUT -n --line-numbers`。

### Step B — 下载并校验最新 Release 二进制

按 `uname -m` 匹配 [`unikgyd/mini-reality` Releases](https://github.com/unikgyd/mini-reality/releases/latest)：

| `uname -m` | Release 文件名后缀 | 目标机型 |
| :--- | :--- | :--- |
| `x86_64` | `x86_64-musl.tar.gz` | GCP、AWS x86、常规 VPS |
| `aarch64` | `aarch64-musl.tar.gz` | 甲骨文 ARM、AWS Graviton |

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

### Step C — 安装二进制、BBR 调优与 systemd 服务

```sh
DIR="${TAR%-musl.tar.gz}"
sudo install -m 755 "/tmp/mr-install/${DIR}/mini-reality" /usr/local/bin/mini-reality
sudo cp "/tmp/mr-install/${DIR}/deploy/99-reality.conf" /etc/sysctl.d/99-reality.conf
sudo sysctl --system
sudo cp "/tmp/mr-install/${DIR}/deploy/mini-reality.service" /etc/systemd/system/mini-reality.service
sudo mkdir -p /etc/mini-reality
rm -rf /tmp/mr-install
```

### Step D — 无交互首次初始化

推荐在搭配 [`mini-vless`](https://github.com/unikgyd/mini-vless) 时开启 **双后量子模式**（`--vless-enc x25519` 或 `--vless-enc mlkem768`）：

```sh
# 默认自动生成 X25519 + ML-DSA-65(pqv) + 扫描同 /24 低调 SNI + VLESS-Enc
EXTRA_FLAGS="--vless-enc x25519"   # 设为 "" 则关闭 VLESS-Enc；也可选 "--vless-enc mlkem768"
# 若同 /24 网段未扫到合适的非大厂 TLS 1.3 + h2 站点，可手动补充:
# EXTRA_FLAGS="${EXTRA_FLAGS} --sni your-lowprofile-domain.com"

sudo /usr/local/bin/mini-reality run -c /etc/mini-reality/config.toml $EXTRA_FLAGS &
INIT_PID=$!
for _ in $(seq 1 30); do [ -s /etc/mini-reality/config.toml ] && break; sleep 1; done
sudo kill "$INIT_PID" 2>/dev/null || true
wait "$INIT_PID" 2>/dev/null || true

sudo systemctl daemon-reload
sudo systemctl enable --now mini-reality
```

### Step E — 放行防火墙 `443/tcp`

```sh
# 若启用了 ufw:
if command -v ufw >/dev/null 2>&1 && sudo ufw status | grep -q "Status: active"; then
  sudo ufw allow 443/tcp
fi

# 若是甲骨文云 Ubuntu 且 INPUT 链存在 REJECT 规则（把 <LINE_NUM> 替换为 REJECT 行号）:
# sudo iptables -I INPUT <LINE_NUM> -p tcp --dport 443 -m state --state NEW -j ACCEPT
# sudo netfilter-persistent save
```

同时确认云厂商控制台防火墙（GCP VPC 防火墙 / Oracle VCN 安全列表 / AWS 安全组）已放行入站 **`TCP 443`**。

### Step F — 验收清单 & 移交给 `mini-vless`

```sh
# 1. 服务与端口状态
sudo systemctl is-active mini-reality
sudo ss -tlnp | grep ':443 '

# 2. 字节级回落验证（应返回目标伪装站的真实 HTTP 响应头）
SNI=$(sudo awk -F'"' '/^sni =/{print $2}' /etc/mini-reality/config.toml)
curl -skI --max-time 8 --resolve "${SNI}:443:127.0.0.1" "https://${SNI}/" | head -n 5

# 3. 内存占用检查
grep -E '^(VmRSS|RssAnon|VmHWM|Threads):' /proc/$(pidof mini-reality)/status

# 4. 导出客户端分享链接（只把这条输出交给用户 / mini-vless 的 /tmp/uri.txt）
sudo /usr/local/bin/mini-reality show-link -c /etc/mini-reality/config.toml
```

### Step G — AI Agent 避坑红线

- **严禁泄露私钥字段**：绝不要打印、提交或公开 `private_key`、`mldsa65_seed`、`decryption` 或 `subscription.token`——对外只提供 `mini-reality show-link` 的输出。
- **严禁选用大厂 / 公共 CDN SNI**（如 `google`、`gstatic`、`googleapis`、`amazon`、`aws`、`cloudfront`、`microsoft`、`azure`、`apple`、`icloud`、`cloudflare`、`akamai`、`fastly`、`qq`、`weixin`、`alibaba`、`aliyun`），避免服务器 IP 被误判为公共节点打爆。
- **甲骨文云 ARM**：排查连不通时务必先看 `iptables -L INPUT -n --line-numbers`。
- **订阅端口安全**：建议按需临时运行 `mini-reality serve-sub --duration 60`，不要长期常驻 `subscription.enabled = true`。
- **配置文件权限保持 `0600`**（`save_atomic` 自动维护）。

---

## 支持的 REALITY + VLESS 全特性

- **后量子 REALITY**：
  - `X25519MLKEM768`（`0x11EC`）混合密钥交换 + `X25519` 回退。
  - 可选 `ML-DSA-65 (pqv)` 证书扩展签名（`fips204`）。
  - 动态 UTCTime 临时叶证书有效期（`now - 1d .. now + 7d`）。
  - 多 TLS Record 分片 `ClientHello` 重组（完整保留原始字节用于无损回落）。
- **VLESS 后量子加密（`mlkem768x25519plus`）**：
  - 支持 `X25519`（32B 私钥）与 `ML-KEM-768`（64B 确定性种子）。
  - 支持 `native`、`xorpub`、`random` 三种模式。
  - 支持 `1rtt` 与 `0rtt`（有界 Ticket 缓存 + 自动 AEAD rekey）。
  - `show-link` 自动从服务端 `decryption` 推导出配套的客户端 `encryption=` 参数。
- **Vision 与 UDP**：
  - 支持 `xtls-rprx-vision` 与 `xtls-rprx-vision-udp443`（64 KiB 缓冲 + Direct Copy，穿透 VLESS-Enc AEAD 同时保留外层 REALITY 与 `XorState`）。
  - 支持 `XUDP`（`CMD_MUX`）基于 `global_id` 的 **Full-Cone NAT** socket 复用与经典 `CMD_UDP`。
  - 支持 TLS 1.3 `KeyUpdate` 握手后流量密钥轮换。
- **常用 REALITY 增强与防护**：
  - 多 SNI `server_names`（精确匹配 + `*.domain.com` 通配符）。
  - 多 `short_ids`（常量时间校验）与多 UUID `uuids`。
  - 有界防重放缓存 `ReplayCache`（命中重放静默回落 `dest`）。
  - `min_client_ver` / `max_client_ver` 客户端版本校验、`spider_x`（`&spx=`）导出。
  - 字节级无损回落，支持 `xver`（`0` 关闭、`1` PROXY Protocol v1、`2` PROXY Protocol v2）。
  - 64 分片单 IP 并发 + 令牌桶限速。
  - 同 `/24` 低调非大厂 TLS 1.3 + `h2` SNI 自动扫描器（内置 17 个大厂/CDN 黑名单关键词）。
  - 可选零框架裸 HTTP/1.1 订阅服务（高位随机端口 + 32 位 hex Token，不匹配静默断开不返 404）。

---

## 配置文件模板（`/etc/mini-reality/config.toml`）

```toml
[server]
listen = "0.0.0.0:443"
public_ip = "YOUR_SERVER_IP"
workers = 0                      # 0 = 拉满全部 CPU 核心
max_conn_per_ip = 128
max_rate_per_ip = 60
fallback_idle_timeout_secs = 45
handshake_timeout_secs = 5
idle_timeout_secs = 300
udp_timeout_secs = 60
max_time_diff_secs = 120

[reality]
uuid = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx"
uuids = []                       # 可选追加多个客户端 UUID
private_key = "base64url_32B"
public_key = "base64url_32B"
short_id = "a1b2c3d4"
short_ids = []                   # 可选追加多个 short_id
sni = "lowprofile.example.org"
server_names = []                # 可选多 SNI 或 "*.example.org"
dest = "lowprofile.example.org:443"
min_client_ver = ""              # 如 "26.0.0"
max_client_ver = ""
xver = 0                         # 0 关闭, 1 PROXY v1, 2 PROXY v2
spider_x = ""                    # show-link 自动导出为 &spx=...
decryption = "none"              # 或 "mlkem768x25519plus.<native|xorpub|random>.<600s|0s>.<key>"
mldsa65_seed = ""                # 开启 pqv 时自动生成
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

## CLI 命令参考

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

## 从源码编译

```sh
# x86_64（GCP / AWS x86）
RUSTFLAGS="-C target-feature=+crt-static,+aes,+sse4.2,+pclmulqdq" \
  cargo build --release --target x86_64-unknown-linux-musl

# aarch64（甲骨文 ARM / AWS Graviton）
RUSTFLAGS="-C target-feature=+crt-static,+aes,+sha2,+neon -C link-self-contained=yes -C linker=rust-lld" \
  cargo build --release --target aarch64-unknown-linux-musl
```

---

## 开源协议

[MIT](LICENSE)
