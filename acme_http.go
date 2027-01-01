package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

type http01Response struct {
	domain, path, value string
}

func (c *http01Response) matches(r *http.Request) bool {
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return r.Method == http.MethodGet && r.URL.Path == c.path && strings.EqualFold(host, c.domain)
}

func (c *http01Response) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !c.matches(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, c.value)
}

type halfCloseConn interface {
	net.Conn
	CloseWrite() error
}

type bufferedForward struct {
	halfCloseConn
	reader io.Reader
}

func (c *bufferedForward) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Inspect port 80 only while an HTTP-01 challenge is active. The relay receives
// the original bytes and TCP half-close support for every other request.
func (m *panelHTTPS) routeHTTP01(conn *net.TCPConn) net.Conn {
	challenge := m.challenge.Load()
	if challenge == nil {
		return conn
	}
	reader := bufio.NewReaderSize(conn, 2048)
	conn.SetReadDeadline(time.Now().Add(time.Second))
	defer conn.SetReadDeadline(time.Time{})
	prefix := "GET " + challenge.path + " "
	for i := 1; i <= len(prefix); i++ {
		part, err := reader.Peek(i)
		if err != nil || part[i-1] != prefix[i-1] {
			return &bufferedForward{conn, reader}
		}
	}

	var taken bytes.Buffer
	header := bufio.NewReader(io.TeeReader(io.LimitReader(reader, 8192), &taken))
	request, err := http.ReadRequest(header)
	if err != nil || !challenge.matches(request) {
		return &bufferedForward{conn, io.MultiReader(&taken, reader)}
	}
	conn.SetWriteDeadline(time.Now().Add(time.Second))
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(challenge.value), challenge.value)
	return nil
}

func acmeAccountKey(dir string) (*ecdsa.PrivateKey, error) {
	return acmeAccountKeyFile(filepath.Join(dir, "acme-account.key"))
}

func acmeAccountKeyFile(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return x509.ParseECPrivateKey(data)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := saveFile(path, raw, 0600); err != nil {
		return nil, err
	}
	return key, nil
}

func (m *panelHTTPS) obtainCertificate(ctx context.Context, domain string, forwardsHTTP func() bool) (certificateFiles, error) {
	var files certificateFiles
	client, err := connectACME(ctx, m.dir, "acme-account.key")
	if err != nil {
		return files, err
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return files, fmt.Errorf("ثبت درخواست گواهی: %w", err)
	}
	for _, url := range order.AuthzURLs {
		if err := m.authorizeHTTP01(ctx, client, domain, url, forwardsHTTP); err != nil {
			return files, fmt.Errorf("اعتبارسنجی دامنه از پورت ۸۰: %w", err)
		}
	}
	return finalizeCertificate(ctx, client, order.URI, domain)
}

func connectACME(ctx context.Context, dir, file string) (*acme.Client, error) {
	key, err := acmeAccountKeyFile(filepath.Join(dir, file))
	if err != nil {
		return nil, fmt.Errorf("آماده‌سازی حساب گواهی: %w", err)
	}
	client := &acme.Client{Key: key, DirectoryURL: acme.LetsEncryptURL}
	if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("اتصال به Let's Encrypt: %w", err)
	}
	return client, nil
}

func finalizeCertificate(ctx context.Context, client *acme.Client, orderURI, domain string, names ...string) (certificateFiles, error) {
	var files certificateFiles
	order, err := client.WaitOrder(ctx, orderURI)
	if err != nil {
		return files, fmt.Errorf("تأیید سفارش گواهی: %w", err)
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return files, err
	}
	if len(names) == 0 {
		names = []string{domain}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, certKey)
	if err != nil {
		return files, err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return files, fmt.Errorf("دریافت گواهی دامنه: %w", err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return files, err
	}
	files.Domain = domain
	files.Key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	for _, cert := range chain {
		files.Certificate = append(files.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	}
	return files, nil
}

func (m *panelHTTPS) authorizeHTTP01(ctx context.Context, client *acme.Client, domain, url string, forwardsHTTP func() bool) error {
	auth, err := client.GetAuthorization(ctx, url)
	if err != nil || auth.Status == acme.StatusValid {
		return err
	}
	var selected *acme.Challenge
	for _, challenge := range auth.Challenges {
		if challenge.Type == "http-01" {
			selected = challenge
			break
		}
	}
	if selected == nil {
		return errors.New("مرجع صدور، اعتبارسنجی HTTP را ارائه نکرد.")
	}
	value, err := client.HTTP01ChallengeResponse(selected.Token)
	if err != nil {
		return err
	}
	reply := &http01Response{domain: domain, path: client.HTTP01ChallengePath(selected.Token), value: value}
	m.challenge.Store(reply)
	defer m.challenge.Store(nil)
	if !forwardsHTTP() {
		listener, err := net.Listen("tcp", ":80")
		if err != nil {
			return errors.New("پورت TCP ۸۰ روی سرور برای اعتبارسنجی در دسترس نیست.")
		}
		server := &http.Server{Handler: reply, ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
		go server.Serve(listener)
		defer server.Close()
	}
	if _, err := client.Accept(ctx, selected); err != nil {
		return err
	}
	_, err = client.WaitAuthorization(ctx, url)
	return err
}
