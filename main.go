// cert-portal: self-service VPN client certificate portal for a home lab.
//
// Flow: phone opens the page -> device name is prefilled -> tap "issue" -> tap "import"
// (which also copies the 6-digit password to the clipboard) -> Cisco Secure Client fetches
// /dl/<token>.p12 by itself -> paste the password to finish the import.
//
// Only dependency: software.sslmate.com/src/go-pkcs12 (pure-Go PKCS#12 that older devices
// accept; no openssl, no temp files).
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ---------- config (environment only) ----------

type config struct {
	BaoAddr      string        // e.g. https://bao.home.miyunda.com:8200
	RoleID       string        // AppRole role_id
	SecretID     string        // AppRole secret_id
	IssuePath    string        // PKI issue endpoint
	BaoCACert    string        // optional PEM bundle when OpenBao's TLS cert is from a private CA
	BaseURL      string        // public URL of this portal, e.g. https://cert.home.miyunda.com
	Listen       string        // listen address
	CertTTL      string        // certificate TTL, parsed by OpenBao, e.g. 8760h
	LinkTTL      time.Duration // lifetime of an import link
	MaxDownloads int           // downloads allowed per link (HEAD not counted)
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func mustEnv(key string) string {
	v := env(key, "")
	if v == "" {
		log.Fatalf("missing environment variable %s", key)
	}
	return v
}

func loadConfig() config {
	c := config{
		BaoAddr:   strings.TrimRight(mustEnv("BAO_ADDR"), "/"),
		RoleID:    mustEnv("BAO_ROLE_ID"),
		SecretID:  mustEnv("BAO_SECRET_ID"),
		IssuePath: strings.Trim(env("BAO_ISSUE_PATH", "pki_int/issue/ocserv-client"), "/"),
		BaoCACert: env("BAO_CACERT", ""),
		BaseURL:   strings.TrimRight(mustEnv("PORTAL_BASE_URL"), "/"),
		Listen:    env("LISTEN", "127.0.0.1:8080"),
		CertTTL:   env("CERT_TTL", "8760h"),
	}
	var err error
	if c.LinkTTL, err = time.ParseDuration(env("LINK_TTL", "3m")); err != nil {
		log.Fatalf("invalid LINK_TTL: %v", err)
	}
	if c.MaxDownloads, err = strconv.Atoi(env("MAX_DOWNLOADS", "3")); err != nil || c.MaxDownloads < 1 {
		log.Fatalf("MAX_DOWNLOADS must be a positive integer")
	}
	return c
}

// ---------- in-memory store for one-time links ----------

type pending struct {
	key      string // dedupe key: device name + client IP
	cn       string
	serial   string
	notAfter time.Time
	password string
	p12      []byte
	expires  time.Time
	left     int // downloads remaining
}

type store struct {
	mu      sync.Mutex
	items   map[string]*pending
	flights map[string]*flight // issues in progress, by dedupe key
}

type flight struct {
	done chan struct{}
	tok  string
	err  error
}

// liveLocked returns the token of an unexpired link for key that still has downloads left.
func (s *store) liveLocked(key string) string {
	now := time.Now()
	for tok, p := range s.items {
		if p.key == key && now.Before(p.expires) && p.left > 0 {
			return tok
		}
	}
	return ""
}

// issueOnce returns a link for key, reusing a pending or in-flight one so double taps and
// retries after a dropped connection from the same device don't mint extra certificates.
// issue must put its result in the store before returning. reused reports a reused link.
func (s *store) issueOnce(ctx context.Context, key string, issue func() (string, error)) (tok string, reused bool, err error) {
	for {
		s.mu.Lock()
		if tok := s.liveLocked(key); tok != "" {
			s.mu.Unlock()
			return tok, true, nil
		}
		f := s.flights[key]
		if f == nil {
			f = &flight{done: make(chan struct{})}
			s.flights[key] = f
			s.mu.Unlock()
			f.tok, f.err = issue()
			s.mu.Lock()
			delete(s.flights, key)
			s.mu.Unlock()
			close(f.done)
			return f.tok, false, f.err
		}
		s.mu.Unlock()
		select {
		case <-f.done:
		case <-ctx.Done():
			return "", false, errClientGone
		}
		if errors.Is(f.err, errClientGone) {
			continue // the first request's client left before issuing; take over
		}
		return f.tok, true, f.err
	}
}

func (s *store) put(tok string, p *pending) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[tok] = p
}

// get peeks without consuming a download (result page, HEAD).
func (s *store) get(tok string) (*pending, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.items[tok]
	if p == nil || time.Now().After(p.expires) || p.left <= 0 {
		return nil, 0
	}
	return p, p.left
}

// take consumes one download and drops the entry when none are left.
func (s *store) take(tok string) (*pending, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.items[tok]
	if p == nil || time.Now().After(p.expires) || p.left <= 0 {
		delete(s.items, tok)
		return nil, 0
	}
	p.left--
	left := p.left
	if left == 0 {
		delete(s.items, tok)
	}
	return p, left
}

func (s *store) janitor() {
	for range time.Tick(30 * time.Second) {
		now := time.Now()
		s.mu.Lock()
		for k, p := range s.items {
			if now.After(p.expires) {
				delete(s.items, k)
			}
		}
		s.mu.Unlock()
	}
}

// ---------- OpenBao ----------

type bao struct {
	cfg  config
	http *http.Client
}

type baoResp struct {
	Auth struct {
		ClientToken string `json:"client_token"`
	} `json:"auth"`
	Data struct {
		Certificate  string   `json:"certificate"`
		PrivateKey   string   `json:"private_key"`
		IssuingCA    string   `json:"issuing_ca"`
		CAChain      []string `json:"ca_chain"`
		SerialNumber string   `json:"serial_number"`
	} `json:"data"`
	Errors []string `json:"errors"`
}

func (b *bao) call(ctx context.Context, path, token string, body any) (*baoResp, error) {
	buf, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.BaoAddr+"/v1/"+path, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out baoResp
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode/100 != 2 {
		if len(out.Errors) > 0 {
			return nil, fmt.Errorf("OpenBao %s: %s", path, strings.Join(out.Errors, "; "))
		}
		return nil, fmt.Errorf("OpenBao %s: HTTP %d", path, resp.StatusCode)
	}
	return &out, nil
}

// errClientGone means the browser left before the certificate was requested, so nothing was issued.
var errClientGone = errors.New("client went away before the certificate was requested")

// issue logs in with AppRole, issues a certificate and packs it into a p12, all in memory.
//
// Login has no side effects, so it follows reqCtx and stops when the client leaves. The issue
// call is detached from reqCtx: once it is sent OpenBao may create the cert, so it runs to
// completion and every later error carries the serial. If the response itself never arrives
// (timeout, network), the portal cannot know whether OpenBao issued; reconcile with
// `bao list pki_int/certs`.
func (b *bao) issue(reqCtx context.Context, cn, password string) (*pending, error) {
	deadline := time.Now().Add(45 * time.Second)

	loginCtx, cancelLogin := context.WithDeadline(reqCtx, deadline)
	defer cancelLogin()
	login, err := b.call(loginCtx, "auth/approle/login", "", map[string]string{
		"role_id": b.cfg.RoleID, "secret_id": b.cfg.SecretID,
	})
	if reqCtx.Err() != nil {
		return nil, errClientGone
	}
	if err != nil {
		return nil, err
	}
	if login.Auth.ClientToken == "" {
		return nil, errors.New("AppRole login returned no token")
	}

	issueCtx, cancelIssue := context.WithDeadline(context.WithoutCancel(reqCtx), deadline)
	defer cancelIssue()
	res, err := b.call(issueCtx, b.cfg.IssuePath, login.Auth.ClientToken, map[string]string{
		"common_name":        cn,
		"ttl":                b.cfg.CertTTL,
		"private_key_format": "pkcs8",
	})
	if err != nil {
		return nil, err
	}
	serial := res.Data.SerialNumber

	leaf, err := parseCert(res.Data.Certificate)
	if err != nil {
		return nil, fmt.Errorf("serial %s: parse certificate: %w", serial, err)
	}
	key, err := parseKey(res.Data.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("serial %s: parse private key: %w", serial, err)
	}
	chainPEM := res.Data.CAChain
	if len(chainPEM) == 0 && res.Data.IssuingCA != "" {
		chainPEM = []string{res.Data.IssuingCA}
	}
	var chain []*x509.Certificate
	for _, p := range chainPEM {
		c, err := parseCert(p)
		if err != nil {
			return nil, fmt.Errorf("serial %s: parse CA chain: %w", serial, err)
		}
		if !c.Equal(leaf) {
			chain = append(chain, c)
		}
	}

	// Legacy = 3DES + SHA-1 MAC, accepted by iOS, Android and older Cisco Secure Client builds.
	p12, err := pkcs12.Legacy.Encode(key, leaf, chain, password)
	if err != nil {
		return nil, fmt.Errorf("serial %s: encode p12: %w", serial, err)
	}
	return &pending{
		cn:       cn,
		serial:   serial,
		notAfter: leaf.NotAfter,
		password: password,
		p12:      p12,
	}, nil
}

func parseCert(s string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		return nil, errors.New("not PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func parseKey(s string) (crypto.PrivateKey, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		return nil, errors.New("not PEM")
	}
	switch blk.Type {
	case "PRIVATE KEY":
		return x509.ParsePKCS8PrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	return nil, fmt.Errorf("unsupported private key type %q", blk.Type)
}

// ---------- helpers ----------

var cnRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,39}$`)

func randToken() string {
	b := make([]byte, 32) // 256 bits
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// randPIN returns 6 digits. The link itself is a 256-bit one-time secret served only over
// LAN TLS; the p12 password is mostly a format requirement, and digits are easiest on a phone.
func randPIN() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func deviceKind(ua string) string {
	switch {
	case strings.Contains(ua, "iPhone"):
		return "iphone"
	case strings.Contains(ua, "iPad"):
		return "ipad"
	case strings.Contains(ua, "Android"):
		return "android"
	case strings.Contains(ua, "Macintosh"): // iPadOS Safari also reports Macintosh; fixed up in JS
		return "mac"
	}
	return "device"
}

// clientIP returns the client address without port (Caddy sets X-Forwarded-For).
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// nameCookie remembers the device name a browser last used, so next year's renewal on the
// same device is prefilled with the same name. It lives in the browser; the server stores
// nothing. Set by the server (not JS) because Safari purges script-written storage of sites
// not visited for a while.
const nameCookie = "cert_portal_cn"

func defaultCN(r *http.Request) string {
	if c, err := r.Cookie(nameCookie); err == nil && cnRe.MatchString(c.Value) {
		return c.Value
	}
	return deviceKind(r.UserAgent()) + "-" + time.Now().Format("0102")
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

// ---------- page ----------

var page = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPN 证书</title>
<meta name="theme-color" content="#faf4ed">
<style>
/* Rosé Pine Dawn. Small text uses --text: --subtle and --love fall below WCAG 4.5:1 here. */
:root{--base:#faf4ed;--surface:#fffaf3;--overlay:#f2e9e1;--muted:#9893a5;--subtle:#797593;--text:#575279;
--love:#b4637a;--gold:#ea9d34;--rose:#d7827e;--pine:#286983;--foam:#56949f;--iris:#907aa9;
--hl-low:#f4ede8;--hl-med:#dfdad9;--hl-high:#cecacd;color-scheme:light}
html{background:var(--base)}
body{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;max-width:460px;margin:28px auto;padding:0 18px;background:var(--base);color:var(--text)}
h2{margin:0 0 18px}
label{font-size:14px;color:var(--text)}
input{width:100%;box-sizing:border-box;padding:13px;font-size:18px;color:var(--text);background:var(--surface);border:1px solid var(--hl-high);border-radius:10px;margin-top:6px}
input:focus{outline:2px solid var(--iris);outline-offset:1px;border-color:var(--iris)}
.btn{display:block;width:100%;box-sizing:border-box;text-align:center;text-decoration:none;background:var(--pine);color:var(--base);border:0;padding:15px;border-radius:12px;font-size:18px;font-weight:600;margin-top:16px;cursor:pointer;-webkit-tap-highlight-color:transparent}
.btn:active{background:var(--foam)}
.btn:disabled{opacity:.7;cursor:progress}
.sec{background:var(--overlay);color:var(--text);font-weight:500;font-size:16px}
.sec:active{background:var(--hl-med)}
.box{background:var(--surface);border:1px solid var(--hl-med);padding:16px;border-radius:12px;margin-top:4px}
.pin{font:700 40px/1.1 ui-monospace,Menlo,monospace;letter-spacing:6px;margin:6px 0 2px;color:var(--iris)}
.muted{color:var(--text);font-size:14px;line-height:1.5}
.err{background:var(--hl-low);border:1px solid var(--hl-med);border-left:4px solid var(--love);color:var(--text);padding:12px;border-radius:10px;margin-top:14px;word-break:break-all}
.hint{margin-top:6px;font-size:13px} .nw{white-space:nowrap}
details{margin-top:18px} summary{color:var(--pine);font-size:15px}
</style></head><body>
{{if .Result}}
  <h2>证书已签发：{{.Result.CN}}</h2>
  <div class="box">
    <div class="muted">导入密码（点下面按钮时会自动复制）</div>
    <div class="pin" id="pin">{{.Result.PIN}}</div>
    <div class="muted">有效期至 {{.Result.NotAfter}}　·　链接 <span id="left">{{.Result.LeftSec}}</span> 秒内有效</div>
  </div>
  <a class="btn" id="go" href="{{.Result.ImportURI}}">导入到 Cisco Secure Client</a>
  {{if .Result.Android}}
  <a class="btn sec" href="{{.Result.DownloadURL}}">备用：下载 .p12，再在 App 里从文件导入</a>
  {{end}}
  <details><summary>点了没反应？</summary>
    <p class="muted">1. 在 Cisco Secure Client 的设置里把「External Control / 外部控制」设为 Prompt 或 Enable。<br>
    2. 也可以在 App 的证书导入界面手动粘贴下面这个链接：</p>
    <input readonly value="{{.Result.DownloadURL}}" onclick="this.select()">
  </details>
  <script>
  document.getElementById('go').addEventListener('click', function(){
    try { navigator.clipboard.writeText(document.getElementById('pin').textContent.trim()); } catch(e) {}
  });
  var s = {{.Result.LeftSec}}, el = document.getElementById('left');
  setInterval(function(){ if (s > 0) { s--; el.textContent = s; } }, 1000);
  </script>
{{else}}
  <h2>VPN 客户端证书</h2>
  <form id="f" method="post" action="/issue">
    <label for="cn">设备名（会成为 VPN 用户名）</label>
    <input id="cn" name="cn" value="{{.DefaultCN}}" required aria-describedby="cn-hint"
           pattern="[A-Za-z0-9][A-Za-z0-9._\-]{1,39}" title="字母、数字、. - _，2–40 位，如 mi-iphone"
           autocapitalize="off" autocorrect="off" spellcheck="false">
    <div class="muted hint" id="cn-hint">字母、数字、. - _，2–40 位。建议用「谁-设备」，如 <span class="nw">mi-iphone</span>、<span class="nw">ma-ipad</span>；这台设备下次会自动填上。</div>
    <button class="btn" id="submit" type="submit">签发证书</button>
  </form>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <script>
  // iPadOS Safari pretends to be a Mac; use touch support to fix the prefilled name.
  var i = document.getElementById('cn');
  if (/^mac-/.test(i.value) && navigator.maxTouchPoints > 1) i.value = i.value.replace(/^mac-/, 'ipad-');

  // A second tap would abort the in-flight request and issue another certificate.
  var f = document.getElementById('f'), b = document.getElementById('submit'), busy = false;
  f.addEventListener('submit', function(e){
    if (busy) { e.preventDefault(); return; }
    busy = true; b.disabled = true; b.textContent = '签发中…';
  });
  // Re-arm the button when the page is restored from the back/forward cache.
  window.addEventListener('pageshow', function(e){
    if (e.persisted) { busy = false; b.disabled = false; b.textContent = '签发证书'; }
  });
  </script>
{{end}}
</body></html>`))

type resultView struct {
	CN          string
	PIN         string
	NotAfter    string
	LeftSec     int
	ImportURI   template.URL // custom schemes must be marked safe or html/template emits #ZgotmplZ
	DownloadURL string
	Android     bool
}

type pageData struct {
	DefaultCN string
	Error     string
	Result    *resultView
}

func render(w http.ResponseWriter, status int, d pageData) {
	noStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := page.Execute(w, d); err != nil {
		log.Printf("render: %v", err)
	}
}

// ---------- main ----------

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(version)
		return
	}
	log.SetFlags(0) // journald adds timestamps
	cfg := loadConfig()

	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.BaoCACert != "" {
		pemBytes, err := os.ReadFile(cfg.BaoCACert)
		if err != nil {
			log.Fatalf("read BAO_CACERT: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			log.Fatalf("BAO_CACERT contains no usable certificate")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	b := &bao{cfg: cfg, http: &http.Client{Transport: tr, Timeout: 30 * time.Second}}
	st := &store{items: map[string]*pending{}, flights: map[string]*flight{}}
	go st.janitor()

	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		render(w, http.StatusOK, pageData{DefaultCN: defaultCN(r)})
	})

	mux.HandleFunc("POST /issue", func(w http.ResponseWriter, r *http.Request) {
		cn := strings.TrimSpace(r.FormValue("cn"))
		if !cnRe.MatchString(cn) {
			render(w, http.StatusBadRequest, pageData{DefaultCN: cn, Error: "设备名只能用 2–40 位字母、数字、点、横线、下划线，且以字母或数字开头"})
			return
		}
		ip := clientIP(r)
		// Keyed by name + IP, not name alone: two devices that pick the same name still get
		// separate certificates, while one device tapping twice or retrying gets one.
		tok, reused, err := st.issueOnce(r.Context(), cn+"|"+ip, func() (string, error) {
			p, err := b.issue(r.Context(), cn, randPIN())
			if err != nil {
				return "", err
			}
			p.key = cn + "|" + ip
			p.expires = time.Now().Add(cfg.LinkTTL)
			p.left = cfg.MaxDownloads
			tok := randToken()
			st.put(tok, p)
			log.Printf("issued cn=%s serial=%s not_after=%s from=%s client_gone=%t",
				cn, p.serial, p.notAfter.Format(time.RFC3339), ip, r.Context().Err() != nil)
			return tok, nil
		})
		switch {
		case errors.Is(err, errClientGone):
			log.Printf("issue SKIPPED cn=%s from=%s: client left before the certificate was requested", cn, ip)
			return
		case err != nil:
			log.Printf("issue FAILED cn=%s from=%s err=%v", cn, ip, err)
			render(w, http.StatusBadGateway, pageData{DefaultCN: cn, Error: "签发失败：" + err.Error()})
			return
		case reused:
			log.Printf("issue REUSED cn=%s from=%s: same device, returning its pending link", cn, ip)
		}
		http.SetCookie(w, &http.Cookie{
			Name: nameCookie, Value: cn, Path: "/", MaxAge: 400 * 24 * 3600,
			HttpOnly: true, Secure: strings.HasPrefix(cfg.BaseURL, "https://"), SameSite: http.SameSiteLaxMode,
		})
		// POST -> 303 -> GET, so refreshing the result page never re-issues.
		http.Redirect(w, r, "/r/"+tok, http.StatusSeeOther)
	})

	mux.HandleFunc("GET /r/{tok}", func(w http.ResponseWriter, r *http.Request) {
		tok := r.PathValue("tok")
		p, _ := st.get(tok)
		if p == nil {
			render(w, http.StatusGone, pageData{DefaultCN: defaultCN(r), Error: "链接已过期或已用完，请重新签发。"})
			return
		}
		dl := cfg.BaseURL + "/dl/" + tok + ".p12"
		render(w, http.StatusOK, pageData{Result: &resultView{
			CN:          p.cn,
			PIN:         p.password,
			NotAfter:    p.notAfter.Local().Format("2006-01-02"),
			LeftSec:     int(time.Until(p.expires).Seconds()),
			ImportURI:   template.URL("anyconnect://import?type=pkcs12&uri=" + url.QueryEscape(dl)),
			DownloadURL: dl,
			Android:     strings.Contains(r.UserAgent(), "Android"),
		}})
	})

	// The GET pattern also matches HEAD; HEAD returns headers only and consumes nothing.
	mux.HandleFunc("GET /dl/{file}", func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutSuffix(r.PathValue("file"), ".p12")
		if !ok {
			http.NotFound(w, r)
			return
		}
		var p *pending
		left := 0
		if r.Method == http.MethodHead {
			p, left = st.get(tok)
		} else {
			p, left = st.take(tok)
		}
		if p == nil {
			log.Printf("download MISS method=%s from=%s ua=%q", r.Method, clientIP(r), r.UserAgent())
			http.NotFound(w, r)
			return
		}
		log.Printf("download cn=%s method=%s left=%d from=%s ua=%q", p.cn, r.Method, left, clientIP(r), r.UserAgent())
		noStore(w)
		w.Header().Set("Content-Type", "application/x-pkcs12")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.p12"`, p.cn))
		w.Header().Set("Content-Length", strconv.Itoa(len(p.p12)))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(p.p12)
	})

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	log.Printf("cert-portal %s listening on %s, base=%s, issue=%s, link_ttl=%s, max_downloads=%d",
		version, cfg.Listen, cfg.BaseURL, cfg.IssuePath, cfg.LinkTTL, cfg.MaxDownloads)
	log.Fatal(srv.ListenAndServe())
}
