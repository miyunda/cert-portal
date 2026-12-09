// fakebao is a minimal OpenBao stand-in for tests. It implements only AppRole login and
// pki_int/issue/ocserv-client, with a throwaway root + intermediate CA generated at startup.
// Credentials: role_id=rid, secret_id=sid. A CN starting with "deny" is rejected; one
// starting with "slow" takes 1s, to test clients that disconnect mid-issue.
// Listen address comes from FAKEBAO_LISTEN (default 127.0.0.1:18200); FAKEBAO_LOGIN_DELAY
// (e.g. 1s) slows down AppRole login. Every issued cert is logged as "fakebao issued cn=<cn>".
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
)

func mkCA(cn string, parent *x509.Certificate, parentKey any) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent, parentKey = t, k
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, &k.PublicKey, parentKey)
	if err != nil {
		log.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func pemCert(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func main() {
	root, rootKey := mkCA("Test Root CA", nil, nil)
	inter, interKey := mkCA("Test Intermediate CA", root, rootKey)
	const token = "s.testtoken"
	loginDelay, _ := time.ParseDuration(os.Getenv("FAKEBAO_LOGIN_DELAY"))

	http.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(loginDelay)
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		if in["role_id"] != "rid" || in["secret_id"] != "sid" {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"invalid role or secret ID"}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": token}})
	})

	http.HandleFunc("/v1/pki_int/issue/ocserv-client", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != token {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
			return
		}
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		cn := in["common_name"]
		if strings.HasPrefix(cn, "deny") {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{fmt.Sprintf("common name %s not allowed by this role", cn)}})
			return
		}
		if strings.HasPrefix(cn, "slow") {
			time.Sleep(time.Second)
		}
		ttl, err := time.ParseDuration(in["ttl"])
		if err != nil {
			ttl = 720 * time.Hour
		}
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		sn, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		t := &x509.Certificate{
			SerialNumber: sn, Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(ttl),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, _ := x509.CreateCertificate(rand.Reader, t, inter, &k.PublicKey, interKey)
		leaf, _ := x509.ParseCertificate(der)
		log.Printf("fakebao issued cn=%s", cn)
		var keyPEM string
		if in["private_key_format"] == "pkcs8" {
			b, _ := x509.MarshalPKCS8PrivateKey(k)
			keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))
		} else {
			keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
		}
		hexsn := fmt.Sprintf("%x", sn.Bytes())
		var parts []string
		for i := 0; i < len(hexsn); i += 2 {
			parts = append(parts, hexsn[i:i+2])
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"certificate": pemCert(leaf), "private_key": keyPEM, "private_key_type": "rsa",
			"issuing_ca": pemCert(inter), "ca_chain": []string{pemCert(inter), pemCert(root)},
			"serial_number": strings.Join(parts, ":"), "expiration": leaf.NotAfter.Unix(),
		}})
	})
	addr := os.Getenv("FAKEBAO_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:18200"
	}
	log.Fatal(http.ListenAndServe(addr, nil))
}
