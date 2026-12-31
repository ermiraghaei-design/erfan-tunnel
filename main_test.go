package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPanel(t *testing.T) {
	c := config{Role: "iran", IP: "192.0.2.1", Port: 14563, User: "admin", Salt: random(16)}
	secret := token(16)
	c.Hash = passwordHash(secret, c.Salt)
	if err := c.certificate(); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(c.Cert, c.Key)
	if err != nil || pair.Leaf.VerifyHostname(c.IP) != nil {
		t.Fatal("invalid TLS certificate")
	}
	n := newNode(c)
	h := newHandler(n)
	post := func(op string, body any, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
		data, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "https://example.test/api/"+op, bytes.NewReader(data))
		r.Header.Set("X-Erfan", "1")
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if post("state", nil, nil, "").Code != 401 {
		t.Fatal("state must require authentication")
	}
	login := map[string]string{"user": "admin", "password": secret}
	w := post("login", login, nil, "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("cookie flags missing")
	}
	if post("state", nil, cookie, "https://other.example").Code != 403 {
		t.Fatal("wrong origin accepted")
	}
	resp := post("state", nil, cookie, "")
	if resp.Code != 200 || !strings.Contains(resp.Body.String(), "14563") || strings.Contains(resp.Body.String(), "Hash") {
		t.Fatal("invalid state")
	}
	id := "012345abcdef"
	if post("ports", map[string]any{"id": id, "ports": "80"}, nil, "").Code != 401 {
		t.Fatal("expected authentication")
	}
	for _, body := range []map[string]any{
		{"id": id, "ports": "14563,80", "protocol": "tcp"},
		{"id": id, "ports": "80", "protocol": "x"},
		{"id": id},
	} {
		w := post("ports", body, cookie, "")
		if w.Code != 400 || strings.Contains(w.Body.String(), "پیدا نشد") {
			t.Fatalf("invalid port request: %s", w.Body.String())
		}
	}
	w = post("ports", map[string]any{"id": id, "ports": examplePorts, "protocol": "both"}, cookie, "")
	if w.Code != 400 || !strings.Contains(w.Body.String(), "پیدا نشد") {
		t.Fatalf("could not decode port request: %s", w.Body.String())
	}
	if post("logout", nil, cookie, "").Code != 200 || post("state", nil, cookie, "").Code != 401 {
		t.Fatal("logout failed")
	}
	login["password"] = "wrong"
	for range 5 {
		if post("login", login, nil, "").Code != 401 {
			t.Fatal("bad login accepted")
		}
	}
	if post("login", login, nil, "").Code != 429 {
		t.Fatal("login throttle failed")
	}
}
func TestAddresses(t *testing.T) {
	c := config{IP: "192.0.2.1"}
	for _, host := range []string{"127.0.0.1", "::1", "ff02::1", "2001:db8::1%em0", "host", "192.0.2.1", "169.254.169.254", "10.0.0.4"} {
		if (target{Host: host, SSHPort: 22, User: "root"}).validate(c, false) == nil {
			t.Errorf("accepted %s", host)
		}
	}
	for _, host := range []string{"2001:db8::2", "198.51.100.3"} {
		if err := (target{Host: host, SSHPort: 22, User: "root"}).validate(c, false); err != nil {
			t.Error(err)
		}
	}
	a, b := (link{Slot: 16383}).ips("iran")
	x, y := (link{Slot: 16383}).ips("abroad")
	if a != y || b != x || a != "10.203.255.253" || b != "10.203.255.254" {
		t.Fatal(a, b, x, y)
	}
	priv, _ := wgtypes.GeneratePrivateKey()
	l := link{ID: "123456abcdef", Host: "192.0.2.2", PeerKey: priv.PublicKey().String(), Port: 51820, MTU: 1380}
	if !l.valid() {
		t.Fatal("invalid link")
	}
	l.MTU = 9999
	if l.valid() {
		t.Fatal("accepted invalid MTU")
	}
}
func TestSSHConfirmation(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) { calls.Add(1); return nil, nil }}
	server.AddHostKey(key)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for range 3 {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			s, _, _, e := ssh.NewServerConn(c, server)
			if e == nil {
				s.Close()
			}
			c.Close()
		}
	}()
	in := target{Host: "127.0.0.1", SSHPort: l.Addr().(*net.TCPAddr).Port, User: "root", Password: token(16)}
	_, fp, err := connect(in, true)
	if err != nil || fp != ssh.FingerprintSHA256(key.PublicKey()) || calls.Load() != 0 {
		t.Fatal("host key lookup failed")
	}
	in.Fingerprint = "SHA256:other"
	if _, _, err = connect(in, false); err == nil || calls.Load() != 0 {
		t.Fatal("unexpected password use")
	}
	in.Fingerprint = fp
	client, _, err := connect(in, false)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	if calls.Load() != 1 {
		t.Fatal("missing authentication")
	}
}
func TestMeasurement(t *testing.T) {
	p, err := startProbe("127.0.0.1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	m, err := measure("127.0.0.1", "127.0.0.1")
	if err != nil || m.Mbps <= 0 || m.Lost != 0 {
		t.Fatal(m, err)
	}
}
