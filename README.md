# cert-portal

家用 VPN 客户端证书自助签发门户：手机在家连 Wi-Fi 时打开网页，一键向 OpenBao 申请客户端证书，
并通过 `anyconnect://import` 直接导入 Cisco Secure Client，出门后用它拨回家里的 ocserv。

Go 单文件，编译成一个约 8 MB 的静态二进制。web01 上不需要 Python、venv、openssl，
只需要这个二进制 + 一个 systemd unit + 一个环境变量文件。

手机端流程：打开书签 → 点「签发证书」（设备名已按机型预填，可改）→ 点「导入到 Cisco Secure Client」
（同时把 6 位导入密码复制进剪贴板）→ App 弹出密码框时粘贴。

![页面截图](docs/screenshot.png)

## 目录

```
main.go                      门户程序（唯一依赖 software.sslmate.com/src/go-pkcs12）
Makefile                     make / make GOARCH=arm64 / make test
deploy/cert-portal.service   systemd unit（DynamicUser + 沙箱）
deploy/cert-portal.env.example  环境变量模板 → /etc/cert-portal.env
deploy/Caddyfile.snippet     Caddy 反代配置片段
test/fakebao/                测试用的假 OpenBao
test/e2e.sh                  本地端到端测试
```

## 0. 编译与本地测试（任意一台装了 Go 1.22+ 的机器）

```bash
make test                    # 首次会 go mod tidy 拉依赖；起假 OpenBao 跑完整流程并用 openssl 校验 p12
make                         # 产出 ./cert-portal（linux/amd64）；web01 是 ARM 用 make GOARCH=arm64
scp cert-portal web01:/tmp/
```

第一次 `go mod tidy` 之后，记得把生成的 `go.mod` / `go.sum` 改动一起提交，锁定依赖版本。

## 1. OpenBao：沿用原来的策略和 AppRole，补上来源 IP 绑定

```bash
bao write auth/approle/role/ocserv-cert-issuer \
  token_policies="ocserv-cert-issuer" \
  token_ttl=5m token_max_ttl=15m \
  secret_id_bound_cidrs="<web01的IP>/32" \
  token_bound_cidrs="<web01的IP>/32"

# 确认签发角色的 max_ttl 不小于 CERT_TTL（默认 8760h）
bao read -field=max_ttl pki_int/roles/ocserv-client
```

这样即使 secret_id 泄露，也只能从 web01 本机登录。

## 2. web01：安装并启动

```bash
sudo install -m 755 /tmp/cert-portal /usr/local/bin/cert-portal
sudo install -m 600 deploy/cert-portal.env.example /etc/cert-portal.env
sudo nano /etc/cert-portal.env              # 填 BAO_ADDR / BAO_ROLE_ID / BAO_SECRET_ID
sudo install -m 644 deploy/cert-portal.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cert-portal

curl -sI http://127.0.0.1:8080/             # 期望 HTTP/1.1 200 OK
journalctl -u cert-portal -f                # 签发、下载都会记一行日志
```

## 3. Caddy

把 `deploy/Caddyfile.snippet` 里的 `@cert` 部分合并进现有的 `*.home.miyunda.com` 站点块，改成你的内网网段，然后：

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

验证：手机连家里 Wi-Fi 打开 https://cert.home.miyunda.com 能直接看到签发页；
连访客 Wi-Fi 或用流量打开应当连接被断开。

## 4. 手机实测

- 先在 Cisco Secure Client 的设置里确认「External Control / 外部控制」是 Prompt 或 Enable，
  否则网页唤起 App 时它会忽略导入命令。
- iOS：签发证书 → 导入到 Cisco Secure Client → Safari 询问是否打开，点打开 → 粘贴密码。
  iOS 上不要用 Safari 直接下载 .p12：那样会走系统描述文件安装，Cisco Secure Client 用不到。
- Android：同上；如果浏览器拦截了 `anyconnect://` 链接，用页面上的「备用：下载 .p12」，再在 App 里从文件导入。
- 第一次实测时看一下 `journalctl -u cert-portal`，`download ... method=... ua=...` 这几行会告诉你
  Cisco 客户端实际是怎么拉文件的（几次请求、有没有 HEAD），据此可以再收紧 `MAX_DOWNLOADS`。
- 验证：切到 4G/5G 拨号，`sudo occtl show users` 里用户名就是刚才的设备名。

## 5. 丢手机时的吊销（建议尽早补上）

签发日志里有序列号：

```bash
journalctl -u cert-portal | grep 'issued cn=iphone-1207'
bao write pki_int/revoke serial_number=<上面的 serial>
```

吊销只有在 ocserv 读到新 CRL 后才生效：在 ocserv.conf 里配 `crl = /etc/ocserv/crl.pem`，
再在 VPN 服务器上加一个定时任务，定期拉取 `<BAO_ADDR>/v1/pki_int/crl/pem`（该接口无需认证）
写到这个文件并执行 `occtl reload`。定时间隔要明显短于 OpenBao CRL 的有效期（默认 72h），比如每小时一次。

## 可调参数

见 `deploy/cert-portal.env.example`：证书有效期、导入链接有效期（默认 3 分钟）、每个链接最多下载次数（默认 3，HEAD 不计）、
OpenBao 用自建 CA 时的根证书路径等。
