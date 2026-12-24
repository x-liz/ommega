# VPS 最小化个人部署

本文只部署核心中转服务，适合自己使用：

- 仅使用 HTTP `10886`
- 不启用 TLS
- 不配置 MySQL
- 不启用卡片、支付和 server keybox
- 使用一个静态 `RELAY_TOKEN` 供 A/B 两端鉴权

服务端仍会在本地创建 `/opt/relay/data/relay_state.db`，用于保存会话和 SOTER 槽位状态。
这个 SQLite 文件由程序自动管理，不需要额外安装数据库。

> HTTP 会明文传输 Token 和管理员密码。即使只是自用，也必须使用随机长 Token 和强密码，
> 不要直接使用仓库 README 里的公开示例值。

## 1. 准备 VPS

以下命令以 Ubuntu / Debian x86_64 为例，使用 root 或有 sudo 权限的账号执行。

```bash
sudo apt update
sudo apt install -y curl ca-certificates
sudo mkdir -p /opt/relay/data
id -u ommega >/dev/null 2>&1 || \
  sudo useradd --system --home-dir /opt/relay --no-create-home --shell /usr/sbin/nologin ommega
sudo chown -R ommega:ommega /opt/relay
```

## 2. 放入服务端二进制

从 GitHub Release 下载 Linux x86_64 musl 版本的服务端程序。Release 工作流默认把 Linux
资产命名为 `relay_rs`；如果下载到的文件名是 `relay_rs-linux-x86_64-musl`，安装时改名为
`relay_rs` 即可。

在本地把二进制上传到 VPS：

```bash
scp relay_rs root@你的VPS_IP:/tmp/relay_rs
```

然后在 VPS 上安装：

```bash
sudo install -m 755 /tmp/relay_rs /opt/relay/relay_rs
sudo chown ommega:ommega /opt/relay/relay_rs
```

## 3. 生成随机凭据

分别执行下面两条命令，得到两个随机字符串：

```bash
openssl rand -hex 32 770963e9c923cc270273e991dc15119599aa09d8797bb8347e4e3439c95e69c7
openssl rand -hex 24
8862f296f0365c0ec5e5c99b7219dc0adf0bb5d75e4699c8
```

- 第一条：作为 `RELAY_TOKEN`，A/B 两端都填写这个值。
- 第二条：作为管理后台的 `RELAY_ADMIN_PASSWORD`。

## 4. 创建 `.env`

```bash
sudo nano /opt/relay/.env
```

填入：

```env
RELAY_BIND=0.0.0.0
RELAY_HTTP_PORT=10886
RELAY_USE_TLS=false

RELAY_TOKEN=替换为第一条随机值
RELAY_ADMIN_USER=admin
RELAY_ADMIN_PASSWORD=替换为第二条随机值
```

不要填写 `RELAY_MYSQL_URL`。不填写时，服务端会以无 MySQL 模式运行。

设置权限：

```bash
sudo chown ommega:ommega /opt/relay/.env
sudo chmod 600 /opt/relay/.env
```

## 5. 配置 systemd

```bash
sudo nano /etc/systemd/system/relay_rs.service
```

填入：

```ini
[Unit]
Description=Ommega Relay Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ommega
Group=ommega
WorkingDirectory=/opt/relay
Environment=RUST_LOG=info
ExecStart=/opt/relay/relay_rs
Restart=always
RestartSec=3
LimitNOFILE=65536
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

`WorkingDirectory=/opt/relay` 必须保留：`.env`、`data/` 等路径都相对于这个目录。

启动服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now relay_rs
sudo systemctl status relay_rs --no-pager
```

查看实时日志：

```bash
journalctl -u relay_rs -f
```

## 6. 放行端口

如果 VPS 启用了 UFW：

```bash
sudo ufw allow OpenSSH
sudo ufw allow 10886/tcp
sudo ufw status
```

如果还没有启用 UFW，可以执行 `sudo ufw enable`。

另外还需要在 VPS 云厂商控制台的防火墙或安全组中放行：

```text
入站 TCP 10886
```

不需要放行 `8443`，因为本文没有启用 TLS。

## 7. 验证服务端

在 VPS 上执行：

```bash
curl -s http://127.0.0.1:10886/api/ping/
```

正常应返回：

```text
pong
```

查看服务状态：

```bash
curl -s http://127.0.0.1:10886/api/health/
```

浏览器可访问：

```text
http://你的VPS_IP:10886/status/
http://你的VPS_IP:10886/jiyin004/
```

管理后台使用 `.env` 中的 `RELAY_ADMIN_USER` 和 `RELAY_ADMIN_PASSWORD` 登录。
无 MySQL 模式下，卡片订单、卡密管理和服务端 keybox 页面不可用，但不影响 A/B 真机转发。

## 8. 配置 B 端

在 B 端设备编辑：

```text
/data/adb/ommega-b/conf/relay.conf
```

填写：

```ini
OMMEGA_RELAY_SERVER=http://你的VPS_IP:10886
OMMEGA_RELAY_DEVICE_ID=device-b-1
OMMEGA_RELAY_MACHINE_ID=
OMMEGA_RELAY_TOKEN=替换为与服务端相同的 RELAY_TOKEN
```

重启 B 端 relay：

```bash
touch /data/adb/ommega-b/run/restart.all
```

## 9. 配置 A 端

在 A 端 WebUI 中填写，或直接编辑：

```text
/data/adb/ommega/ommegadata/config
```

填写：

```text
url: http://你的VPS_IP:10886
token: 替换为与服务端相同的 RELAY_TOKEN
device_id:
tls_insecure: false
remote: on
```

说明：

- 只有一台 B 时，`device_id` 可以留空，服务端会自动选择在线 B。
- 如果希望固定到上述 B，可以填写 `device_id: device-b-1`。
- A/B 两端使用的 `RELAY_TOKEN` 必须完全一致。
- `tls_insecure` 在 HTTP 模式下不会生效，填 `false` 即可。

## 10. 验证完整链路

1. 打开状态页，确认 B 端设备在线：
   `http://你的VPS_IP:10886/status/`
2. 在 A 端打开被接管的 App，触发一次密钥生成或签名。
3. 在服务端查看任务：
   `http://你的VPS_IP:10886/jiyin004/`
4. 如需排查问题，在 VPS 查看日志：

```bash
journalctl -u relay_rs -n 200 --no-pager
```

## 更新服务端二进制

替换二进制前后，`/opt/relay/data/relay_state.db` 保持不变：

```bash
sudo systemctl stop relay_rs
sudo install -m 755 /tmp/relay_rs.new /opt/relay/relay_rs
sudo chown ommega:ommega /opt/relay/relay_rs
sudo systemctl start relay_rs
sudo systemctl status relay_rs --no-pager
```

## 不需要安装的组件

最小化部署不需要：

- MySQL
- Nginx / Caddy
- mihomo / 出站代理
- TLS 证书
- 卡片或支付配置
- 服务端 keybox

只要 A/B 模块、VPS 上的 `relay_rs`、静态 Token 和 `10886/tcp` 端口即可完成核心转发。
