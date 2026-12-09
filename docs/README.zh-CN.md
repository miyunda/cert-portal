# cert-portal

[English](../README.md) | 简体中文

[![ci](https://img.shields.io/github/actions/workflow/status/miyunda/cert-portal/ci.yml?branch=main&label=ci)](https://github.com/miyunda/cert-portal/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/miyunda/cert-portal?color=286983)](https://github.com/miyunda/cert-portal/releases/latest)
[![go](https://img.shields.io/github/go-mod/go-version/miyunda/cert-portal?color=56949f)](../go.mod)
[![platform](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-907aa9)](https://github.com/miyunda/cert-portal/releases/latest)

家用 VPN 客户端证书自助签发门户。手机连着家里 Wi-Fi 时打开这个页面，点一下就能从 OpenBao
申请客户端证书，并通过 `anyconnect://import` 直接导入 Cisco Secure Client。出门在外时，用这张证书拨回家里的 ocserv。

只有一个 Go 静态二进制（约 9 MB，支持 linux/amd64 和 linux/arm64）。服务器上不需要 Python、虚拟环境或 openssl，
只要这个二进制、一个 systemd 服务文件和一个环境变量文件。

手机上的操作：打开书签 → 点「签发证书」（设备名已按机型预填，可修改）→ 点「导入到 Cisco Secure Client」
（同时把 6 位导入密码复制到剪贴板）→ App 弹出密码框时粘贴。

![页面截图](screenshot.png)

## 安装 / 升级

在 web 服务器（带 systemd 的 Linux）上运行：

```bash
curl -fsSL https://raw.githubusercontent.com/miyunda/cert-portal/main/install.sh | sudo bash
```

脚本会自动识别 CPU 架构，下载最新版本并用 `SHA256SUMS` 校验，安装 `/usr/local/bin/cert-portal` 和 systemd 服务，
并设为开机自启。首次安装时会询问 `BAO_ADDR`、`BAO_ROLE_ID`、`BAO_SECRET_ID` 和 `PORTAL_BASE_URL`，
写入 `/etc/cert-portal.env`（属主 root，权限 600）。再运行一次就是升级，会保留原有配置文件。

```bash
curl -fsSL https://raw.githubusercontent.com/miyunda/cert-portal/main/install.sh | sudo bash -s -- --version v0.1.0
curl -fsSL https://raw.githubusercontent.com/miyunda/cert-portal/main/install.sh | sudo bash -s -- --no-prompt
curl -fsSL https://raw.githubusercontent.com/miyunda/cert-portal/main/install.sh | sudo bash -s -- --uninstall
```

`--no-prompt` 不提问，直接装一份带注释的模板，改好 `/etc/cert-portal.env` 后执行
`sudo systemctl restart cert-portal`。`--uninstall` 会保留配置文件。

检查：

```bash
curl -sI http://127.0.0.1:8080/      # 期望 HTTP/1.1 200 OK
journalctl -u cert-portal -f         # 每次签发、每次下载各记一行
```

## 1. OpenBao：把 AppRole 绑定到 web 服务器

沿用原来的策略和 AppRole，再绑定 web 服务器的 IP：

```bash
bao write auth/approle/role/ocserv-cert-issuer \
  token_policies="ocserv-cert-issuer" \
  token_ttl=5m token_max_ttl=15m \
  secret_id_bound_cidrs="<web服务器IP>/32" \
  token_bound_cidrs="<web服务器IP>/32"

# 角色的 max_ttl 不能小于 CERT_TTL（默认 8760h），no_store 必须保持 false
bao read pki_int/roles/ocserv-client
```

这样即使 `secret_id` 泄露，也只能从 web 服务器本机登录。

## 2. Caddy

把 [`deploy/Caddyfile.snippet`](../deploy/Caddyfile.snippet) 里的 `@cert` 部分合并进现有的
`*.home.miyunda.com` 站点块，改成你的内网网段，然后：

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

连家里 Wi-Fi 打开 `https://cert.home.miyunda.com` 应能看到页面；连访客 Wi-Fi 或用移动数据时连接应被断开。

## 3. 手机实测

- 在 Cisco Secure Client 设置里把「External Control / 外部控制」设为 Prompt 或 Enable，
  否则 App 会忽略浏览器发来的导入指令。
- iOS：签发 → 导入 → 允许 Safari 打开 App → 粘贴密码。iOS 上不要用 Safari 直接下载 `.p12`：
  那样会装成系统描述文件，Cisco Secure Client 用不了。
- Android：同上；如果浏览器拦截了 `anyconnect://`，用页面上的备用下载链接，再在 App 里从文件导入。
- 第一次真机导入时开着 `journalctl -u cert-portal`，`download ... method=... ua=...` 这几行能看出
  客户端实际怎么拉文件，据此可以再调小 `MAX_DOWNLOADS`。
- 然后切到移动数据拨号，`sudo occtl show users` 里应能看到设备名。

## 4. 证书台账与吊销

台账以 OpenBao 为准。只要签发角色保持 `no_store=false`，OpenBao 签出的每张证书都存在 PKI 里，
吊销和 CRL 也在 OpenBao。门户本身不存任何状态，journald 日志补充 OpenBao 没有的信息
（设备名对应的序列号、客户端 IP 和 UA）。

### 设备名

设备名会成为证书的 CN 和 ocserv 用户名，所以要能看出是哪台设备：用「谁-设备」，比如 `mi-iphone`、
`mi-ipad`、`ma-iphone`。浏览器拿不到设备自己的名字或具体型号，默认名（`iphone-1209`）对同一天签发的
所有 iPhone 都一样。第一次签发时输入一个真名字；这台设备的浏览器会用 cookie 记住它，下次自动填上，
每年续签都沿用同一个名字，旧证书到期自然失效。

### 日志含义

| 日志 | 含义 |
| --- | --- |
| `issued cn=... serial=... client_gone=false` | 已签发，设备看到了结果页 |
| `issued ... client_gone=true` | 已签发，但浏览器在看到结果前离开了；除非同一设备随后领走了它（`issue REUSED`），否则建议吊销 |
| `issue REUSED cn=...` | 同一设备（设备名 + IP）在链接待领取或签发中时又点了一次或重试；没有签新证书 |
| `issue SKIPPED cn=...` | 浏览器在发起签发前离开；没有签发 |
| `issue FAILED ... err=serial ...` | OpenBao 已签发但门户后续处理失败；吊销这个序列号 |

如果签发请求超时或响应丢失，门户无法知道 OpenBao 是否已签发，日志里也就没有序列号，
这时用 `bao list pki_int/certs` 对账。

```bash
bao list pki_int/certs                            # 所有已存证书的序列号
bao read pki_int/cert/<serial>                    # 证书 PEM 和 revocation_time
journalctl -u cert-portal | grep 'issued cn=mi-iphone'     # 查某台设备的序列号
bao write pki_int/revoke serial_number=<serial>
```

吊销要等 ocserv 读到新的 CRL 才生效：在 `ocserv.conf` 里配 `crl = /etc/ocserv/crl.pem`，
再在 VPN 服务器上加一个每小时的定时任务，拉取 `<BAO_ADDR>/v1/pki_int/crl/pem`（无需认证）
写入该文件并执行 `occtl reload`。间隔要明显短于 OpenBao 里 CRL 的有效期（默认 72h）。

## 配置项

所有配置都在 `/etc/cert-portal.env`，模板见
[`deploy/cert-portal.env.example`](../deploy/cert-portal.env.example)。

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `BAO_ADDR` | 必填 | OpenBao 地址 |
| `BAO_ROLE_ID` / `BAO_SECRET_ID` | 必填 | AppRole 凭据 |
| `PORTAL_BASE_URL` | 必填 | 门户对外地址 |
| `BAO_ISSUE_PATH` | `pki_int/issue/ocserv-client` | PKI 签发路径 |
| `BAO_CACERT` | 系统证书库 | OpenBao HTTPS 证书的 CA |
| `CERT_TTL` | `8760h` | 客户端证书有效期 |
| `LINK_TTL` | `3m` | 导入链接有效期 |
| `MAX_DOWNLOADS` | `3` | 每个链接可下载次数（HEAD 不计） |
| `LISTEN` | `127.0.0.1:8080` | 监听地址（只给 Caddy） |

## 开发

需要 Go（版本见 `go.mod`）、curl 和 openssl。

```bash
make test              # 用假 OpenBao 跑端到端测试，并用 openssl 校验 p12
make                   # 生成 linux/amd64 的 ./cert-portal；ARM 用 make GOARCH=arm64
make dist              # dist/：两个架构的二进制、部署文件、install.sh、SHA256SUMS
```

## 发布

每次 push 和 PR 都会跑 CI（`.github/workflows/ci.yml`）：vet、端到端测试和交叉编译。
推送 `v*` 标签会触发 `.github/workflows/release.yml`，编译两个架构并发布 GitHub Release，
附带 `install.sh` 需要的所有文件：

```bash
git tag v0.1.0
git push origin v0.1.0
```

## 目录

```
main.go                         门户程序（唯一依赖 software.sslmate.com/src/go-pkcs12）
install.sh                      curl | bash 安装 / 升级 / 卸载脚本
Makefile                        build、dist、test
deploy/cert-portal.service      systemd 服务（DynamicUser + 沙箱）
deploy/cert-portal.env.example  环境变量模板 → /etc/cert-portal.env
deploy/Caddyfile.snippet        Caddy 反代配置片段
test/fakebao/                   测试用的假 OpenBao
test/e2e.sh                     端到端测试
.github/workflows/              CI 与发布
docs/README.zh-CN.md            中文 README
```
