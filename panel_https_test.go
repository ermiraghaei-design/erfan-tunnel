package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestArvanDNSRecordLifecycle(t *testing.T) {
	const zone = "example.org"
	const proof = "fixture-value"
	const recordID = "managed-proof-01"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Apikey fake-key" {
			t.Error("authorization header missing")
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/"+zone+"/dns-records":
			var body struct {
				Type, Name string
				Value      map[string]string
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Type != "txt" ||
				body.Name != "_acme-challenge.panel" || body.Value["text"] != proof {
				t.Error("unexpected TXT record")
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(201)
			io.WriteString(w, `{"data":{"id":"managed-proof-01"}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/"+zone+"/dns-records/"+recordID:
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	dns := newArvanDNS(zone, "fake-key")
	dns.base = server.URL + "/"
	ctx := context.Background()
	record, err := dns.createTXT(ctx, "_acme-challenge.panel."+zone, proof)
	if err != nil || record.ID != recordID || record.Zone != zone {
		t.Fatalf("create TXT: %+v %v", record, err)
	}
	if err := dns.remove(ctx, record); err != nil {
		t.Fatal(err)
	}
	if _, err := dns.createTXT(ctx, "_acme-challenge.other.invalid", proof); err == nil {
		t.Fatal("created a record outside the configured zone")
	}
	if err := dns.remove(ctx, arvanRecord{Zone: "other.invalid", ID: recordID}); err == nil {
		t.Fatal("accepted a record from another zone for deletion")
	}
}

func TestHTTPSArvanSettingsHideCredentials(t *testing.T) {
	m := newPanelHTTPS(t.TempDir(), 14563)
	settings := httpsSettings{Domain: "panel.example.org", Method: "dns-01", Zone: "example.org", ArvanKey: "fixture-private-api-key"}
	if err := m.configure(settings); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(m.snapshot())
	if err != nil || strings.Contains(string(payload), settings.ArvanKey) {
		t.Fatal("status disclosed the API key")
	}
	reloaded := newPanelHTTPS(m.dir, m.port)
	if s := reloaded.snapshot(); !s.ArvanReady || s.Zone != settings.Zone || s.Method != "dns-01" {
		t.Fatalf("DNS settings did not survive reloading: %+v", s)
	}
}

func TestPanelHTTPSSettings(t *testing.T) {
	dir := t.TempDir()
	m := newPanelHTTPS(dir, 14563)
	const domain = "panel.example.org"
	if err := m.configure(httpsSettings{Domain: "PANEL.Example.org."}); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"https://panel.example.org", "*.example.org", "203.0.113.1", "localhost", ".", "panel.example.org:80"} {
		if err := m.configure(httpsSettings{Domain: invalid}); err == nil {
			t.Errorf("accepted invalid domain %q", invalid)
		}
	}
	if s := m.snapshot(); s.Domain != domain || s.Status != "pending" {
		t.Fatalf("unexpected settings: %+v", s)
	}

	key, err := acmeAccountKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{domain},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files := certificateFiles{
		Domain: domain, Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}),
	}
	if err := writeJSON(filepath.Join(dir, httpsCertificateName), files); err != nil {
		t.Fatal(err)
	}
	reloaded := newPanelHTTPS(dir, 14563)
	status := reloaded.snapshot()
	if status.URL != "https://panel.example.org:14563/" || status.Status != "active" ||
		status.NextCheck == nil || !status.NextCheck.Before(template.NotAfter) || !status.NextCheck.After(now) {
		t.Fatalf("missing active certificate or renewal date: %+v", status)
	}
	fallback := &tls.Certificate{}
	managed, _ := reloaded.certificateFor(&tls.ClientHelloInfo{ServerName: domain}, fallback)
	ipCert, _ := reloaded.certificateFor(&tls.ClientHelloInfo{ServerName: "192.0.2.1"}, fallback)
	if managed == fallback || ipCert != fallback {
		t.Fatal("certificate selection did not match the hostname")
	}
}

func TestHTTPSManualRetry(t *testing.T) {
	m := newPanelHTTPS(t.TempDir(), 14563)
	m.settings.Domain = "panel.example.org"
	m.lastErr = "validation failed"
	m.retry = time.Now().Add(time.Hour)
	if !m.snapshot().CanRetry {
		t.Fatal("manual retry was not available after validation failed")
	}
	if err := m.retryIssue(); err != nil {
		t.Fatal(err)
	}
	if !m.retry.IsZero() || m.lastErr != "" {
		t.Fatal("retry did not queue a fresh order")
	}
	m.lastErr = "validation failed again"
	if m.snapshot().CanRetry || m.retryIssue() == nil {
		t.Fatal("manual retry bypassed the cooldown")
	}
}

func TestHTTPSWildcardCertificateScope(t *testing.T) {
	const zone = "example.org"
	const domain = "panel.example.org"
	settings := httpsSettings{Domain: domain, Method: "dns-01", Zone: zone, Wildcard: true}
	m := newPanelHTTPS(t.TempDir(), 14563)
	if err := m.configure(settings); err != nil {
		t.Fatal(err)
	}
	if settings.coversScope(&tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{domain}}}) {
		t.Fatal("single-name certificate satisfied the wildcard request")
	}
	cert := &tls.Certificate{Leaf: &x509.Certificate{
		DNSNames: []string{zone, "*." + zone}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}}
	m.cert = cert
	fallback := &tls.Certificate{}
	for _, host := range []string{zone, domain, "www." + zone} {
		got, _ := m.certificateFor(&tls.ClientHelloInfo{ServerName: host}, fallback)
		if got != cert {
			t.Errorf("scope did not serve %s", host)
		}
	}
	for _, host := range []string{"a.b." + zone, "elsewhere.example", "192.0.2.1"} {
		got, _ := m.certificateFor(&tls.ClientHelloInfo{ServerName: host}, fallback)
		if got != fallback {
			t.Errorf("wildcard served outside its scope for %s", host)
		}
	}
}

func TestHTTP01RelayPreservesOtherTraffic(t *testing.T) {
	m := newPanelHTTPS(t.TempDir(), 14563)
	const path = "/.well-known/acme-challenge/fixture"
	const proof = "certificate-proof-fixture"
	m.challenge.Store(&http01Response{domain: "panel.example.org", path: path, value: proof})
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, tc := range []struct {
		request string
		proof   bool
	}{
		{"GET " + path + " HTTP/1.1\r\nHost: panel.example.org\r\n\r\n", true},
		{"GET " + path + " HTTP/1.1\r\nHost: other.example.org\r\n\r\n", false},
		{"GET /app HTTP/1.1\r\nHost: panel.example.org\r\n\r\n", false},
		{"\x00\xffopaque forwarded payload", false},
	} {
		done := make(chan error, 1)
		go func() {
			conn, err := listener.AcceptTCP()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			if stream := m.routeHTTP01(conn); stream != nil {
				_, err = io.Copy(conn, stream)
			}
			done <- err
		}()
		client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		client.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(client, tc.request); err != nil {
			t.Fatal(err)
		}
		client.CloseWrite()
		reply, err := io.ReadAll(client)
		client.Close()
		if serverErr := <-done; err != nil || serverErr != nil {
			t.Fatalf("reading relay: %v, serving: %v", err, serverErr)
		}
		if tc.proof && !strings.HasSuffix(string(reply), "\r\n\r\n"+proof) || !tc.proof && string(reply) != tc.request {
			t.Fatalf("unexpected reply for %q: %q", tc.request, reply)
		}
	}
}
