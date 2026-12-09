# cert-portal

English | [简体中文](docs/README.zh-CN.md)

[![ci](https://img.shields.io/github/actions/workflow/status/miyunda/cert-portal/ci.yml?branch=main&label=ci)](https://github.com/miyunda/cert-portal/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/miyunda/cert-portal?color=286983)](https://github.com/miyunda/cert-portal/releases/latest)
[![go](https://img.shields.io/github/go-mod/go-version/miyunda/cert-portal?color=56949f)](go.mod)
[![platform](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-907aa9)](https://github.com/miyunda/cert-portal/releases/latest)

Self-service VPN client certificates for a home lab. While a phone is on the home Wi-Fi it
opens this page, gets a client certificate from OpenBao in one tap, and hands it straight to
Cisco Secure Client via `anyconnect://import`. Away from home, that certificate dials back
into the home ocserv.

One static Go binary (~9 MB, linux/amd64 and linux/arm64). No Python, venv or openssl on the
server: just the binary, a systemd unit and an env file.

Phone flow: open the bookmark → tap **签发证书** (device name is prefilled from the model,
editable) → tap **导入到 Cisco Secure Client** (also copies the 6-digit import password to the
clipboard) → paste the password when the app asks.

![screenshot](docs/screenshot.png)

## Install / upgrade

On the web host (Linux with systemd):

```bash
curl -fsSL https://raw.githubusercontent.com/miyunda/cert-portal/main/install.sh | sudo bash
```

The script picks the right architecture, downloads the latest release, verifies `SHA256SUMS`,
installs `/usr/local/bin/cert-portal` and the systemd unit, and enables the service on boot.
On first install it asks for `BAO_ADDR`, `BAO_ROLE_ID`, `BAO_SECRET_ID` and
`PORTAL_BASE_URL` and writes them to `/etc/cert-portal.env` (root, mode 600). Re-running it
upgrades the binary and keeps the env file.

```bash
curl -fsSL https://raw.githubusercontent.com/miyunda/cert-portal/main/install.sh | sudo bash -s -- --version v0.1.0
curl -fsSL https://raw.githubusercontent.com/miyunda/cert-portal/main/install.sh | sudo bash -s -- --no-prompt
curl -fsSL https://raw.githubusercontent.com/miyunda/cert-portal/main/install.sh | sudo bash -s -- --uninstall
```

`--no-prompt` installs the commented template instead; edit `/etc/cert-portal.env`, then
`sudo systemctl restart cert-portal`. `--uninstall` keeps the env file.

Check it:

```bash
curl -sI http://127.0.0.1:8080/      # expect HTTP/1.1 200 OK
journalctl -u cert-portal -f         # one line per issue and per download
```

## 1. OpenBao: AppRole bound to the web host

Reuse the existing policy and AppRole, and bind them to the web host's IP:

```bash
bao write auth/approle/role/ocserv-cert-issuer \
  token_policies="ocserv-cert-issuer" \
  token_ttl=5m token_max_ttl=15m \
  secret_id_bound_cidrs="<web-host-ip>/32" \
  token_bound_cidrs="<web-host-ip>/32"

# The role's max_ttl must be >= CERT_TTL (default 8760h), and no_store must stay false
bao read pki_int/roles/ocserv-client
```

A leaked `secret_id` is then only usable from the web host itself.

## 2. Caddy

Merge the `@cert` block from [`deploy/Caddyfile.snippet`](deploy/Caddyfile.snippet) into the
existing `*.home.miyunda.com` site, set your LAN subnet, then:

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

From the home Wi-Fi, `https://cert.home.miyunda.com` should show the page; from guest Wi-Fi or
mobile data the connection should be dropped.

## 3. Testing on a phone

- In Cisco Secure Client settings, set **External Control** to *Prompt* or *Enable*, otherwise
  the app ignores import commands from the browser.
- iOS: issue → import → allow Safari to open the app → paste the password. Do not download the
  `.p12` in Safari on iOS: it becomes a system profile that Cisco Secure Client cannot use.
- Android: same; if the browser blocks `anyconnect://`, use the fallback download link and
  import the file from inside the app.
- On the first real import, watch `journalctl -u cert-portal`: the `download ... method=... ua=...`
  lines show how the client fetches the file, so you can tighten `MAX_DOWNLOADS`.
- Then switch to mobile data and connect; `sudo occtl show users` should list the device name.

## 4. Certificate records and revocation

OpenBao is the system of record. Every certificate it issues is stored under the PKI mount
(as long as the role keeps `no_store=false`), and revocation and the CRL live there too. The
portal keeps no state; its journald lines add the context OpenBao lacks (device name → serial,
client IP and User-Agent).

### Device names

The device name becomes the certificate CN and the ocserv username, so make it say which
device it is: `<who>-<device>`, e.g. `mi-iphone`, `mi-ipad`, `ma-iphone`. The browser can't
tell the portal the device's own name or exact model, so the default (`iphone-1209`) is the
same for every iPhone issued that day. Type a real name the first time; a cookie in that
browser prefills it next time, so yearly renewals keep the same name and the old cert simply
expires.

### Log lines

| Line | Meaning |
| --- | --- |
| `issued cn=... serial=... client_gone=false` | Issued and shown to the device |
| `issued ... client_gone=true` | Issued, but the browser left before seeing the result; revoke it unless the same device picked it up afterwards (`issue REUSED`) |
| `issue REUSED cn=...` | Same device (name + IP) tapped again or retried while a link was pending or in flight; no new cert |
| `issue SKIPPED cn=...` | Browser left before the issue call; nothing issued |
| `issue FAILED ... err=serial ...` | OpenBao issued but the portal failed afterwards; revoke that serial |

If an issue call times out or its response is lost, the portal can't know whether OpenBao
issued, so no serial is logged. Reconcile with `bao list pki_int/certs`.

```bash
bao list pki_int/certs                            # all stored serials
bao read pki_int/cert/<serial>                    # PEM + revocation_time
journalctl -u cert-portal | grep 'issued cn=mi-iphone'     # find a device's serials
bao write pki_int/revoke serial_number=<serial>
```

Revocation only takes effect once ocserv reads a fresh CRL: set `crl = /etc/ocserv/crl.pem`
in `ocserv.conf`, and on the VPN host run an hourly job that fetches
`<BAO_ADDR>/v1/pki_int/crl/pem` (no auth needed) into that file and runs `occtl reload`.
Keep the interval well below the CRL expiry in OpenBao (72h by default).

## Configuration

All settings come from `/etc/cert-portal.env`; see
[`deploy/cert-portal.env.example`](deploy/cert-portal.env.example).

| Variable | Default | Meaning |
| --- | --- | --- |
| `BAO_ADDR` | required | OpenBao URL |
| `BAO_ROLE_ID` / `BAO_SECRET_ID` | required | AppRole credentials |
| `PORTAL_BASE_URL` | required | Public URL of the portal |
| `BAO_ISSUE_PATH` | `pki_int/issue/ocserv-client` | PKI issue endpoint |
| `BAO_CACERT` | system trust store | CA bundle for OpenBao's TLS cert |
| `CERT_TTL` | `8760h` | Client certificate lifetime |
| `LINK_TTL` | `3m` | Import link lifetime |
| `MAX_DOWNLOADS` | `3` | Downloads per link (HEAD not counted) |
| `LISTEN` | `127.0.0.1:8080` | Listen address (Caddy only) |

## Development

Requires Go (see `go.mod`), curl and openssl.

```bash
make test              # end-to-end against a fake OpenBao, checks the p12 with openssl
make                   # ./cert-portal for linux/amd64; make GOARCH=arm64 for ARM
make dist              # dist/: both binaries, deploy files, install.sh, SHA256SUMS
```

## Releasing

CI (`.github/workflows/ci.yml`) runs vet, the end-to-end test and a cross-compile on every
push and pull request. Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds
both architectures and publishes a GitHub release with the assets `install.sh` expects:

```bash
git tag v0.1.0
git push origin v0.1.0
```

## Layout

```
main.go                         the portal (only dependency: software.sslmate.com/src/go-pkcs12)
install.sh                      curl | bash installer / upgrader / uninstaller
Makefile                        build, dist, test
deploy/cert-portal.service      systemd unit (DynamicUser + sandboxing)
deploy/cert-portal.env.example  env template → /etc/cert-portal.env
deploy/Caddyfile.snippet        Caddy reverse-proxy snippet
test/fakebao/                   fake OpenBao for tests
test/e2e.sh                     end-to-end test
.github/workflows/              CI and release
docs/README.zh-CN.md            Chinese README
```
