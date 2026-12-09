# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this is

A single-binary Go web app for a home lab: phones on the home LAN request a VPN client
certificate from OpenBao (AppRole → `pki_int/issue/...`), and the portal hands it to Cisco
Secure Client as a password-protected PKCS#12 via `anyconnect://import`. Caddy terminates TLS
in front of it and restricts access to the LAN; the VPN server is ocserv.

Audience: the owner alone, on their own devices. Explanations aimed at first-time visitors
(whose VPN this is, who to contact, onboarding copy) are out of scope; don't add them or flag
their absence in reviews.

## Commands

```bash
make test        # end-to-end test against test/fakebao; must pass before committing
make             # linux/amd64 binary (GOARCH=arm64 for ARM)
make dist        # release assets in dist/ (both arches + deploy files + SHA256SUMS)
gofmt -l . && go vet ./...
bash -n install.sh
```

## Design constraints (keep these)

- **One binary, minimal dependencies.** Only `software.sslmate.com/src/go-pkcs12` beyond the
  standard library. No web framework, no database, no runtime deps on the server.
- **Stateless.** OpenBao is the system of record for issued certs, revocation and CRL. The
  portal keeps only short-lived one-time links in memory; journald logs are the audit trail.
  The device-name cookie lives in the browser, not on the server.
  The systemd unit runs with `DynamicUser` and no writable paths, so don't add on-disk state.
- **Secrets stay in memory.** No temp files for keys, no secrets in argv or logs.
- **p12 must use `pkcs12.Legacy`** (3DES + SHA-1 MAC): older iOS and Cisco Secure Client builds reject
  modern (AES/PBES2) encodings.
- **Phone-first UX.** Fewest taps and keystrokes; POST → 303 → GET so refresh never re-issues.
- **One cert per device per attempt.** Issues are deduplicated by device name + client IP
  (pending or in-flight); login follows the request context, the issue call does not. Keep
  these when touching `/issue`; `test/e2e.sh` covers them.
- **Release assets are a contract with `install.sh`:** `cert-portal-linux-{amd64,arm64}`,
  `cert-portal.service`, `cert-portal.env.example`, `SHA256SUMS`. Change both together.

## Conventions

- Code, identifiers, comments, logs, README and commit messages in English.
- User-facing page text is Chinese.
- `README.md` (English) and `docs/README.zh-CN.md` (Chinese) must stay in sync; update both.
- Page styling uses the Rosé Pine Dawn palette via CSS variables in the template in `main.go`;
  reuse the existing variables instead of adding new colors.
- Never commit to `main`; use branches like `feat/...`, `fix/...`, `docs/...`.
- Never commit real `.env` files, keys, `.p12` or `.pem` files (see `.gitignore`).
