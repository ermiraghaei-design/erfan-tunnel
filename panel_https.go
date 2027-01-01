package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const httpsConfigName = "panel-https.json"
const httpsCertificateName = "panel-certificate.json"

var hostnameLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func panelDomain(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", nil
	}
	domain := strings.ToLower(strings.TrimSuffix(input, "."))
	if len(domain) <= 253 && strings.Contains(domain, ".") && net.ParseIP(domain) == nil {
		parts := strings.Split(domain, ".")
		for _, label := range parts {
			if !hostnameLabel.MatchString(label) {
				return "", errors.New("نام دامنه معتبر نیست.")
			}
		}
		return domain, nil
	}
	return "", errors.New("نام کامل دامنه را بدون آدرس وب یا شمارهٔ پورت وارد کنید.")
}

type httpsSettings struct {
	Domain string `json:"domain"`
}

type certificateFiles struct {
	Domain      string
	Certificate []byte
	Key         []byte
}

func (c certificateFiles) pair(domain string) (*tls.Certificate, error) {
	if c.Domain != domain {
		return nil, errors.New("certificate belongs to a different domain")
	}
	pair, err := tls.X509KeyPair(c.Certificate, c.Key)
	if err != nil {
		return nil, err
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
	}
	if err := pair.Leaf.VerifyHostname(domain); err != nil {
		return nil, err
	}
	return &pair, nil
}

type httpsStatus struct {
	Domain    string     `json:"domain"`
	URL       string     `json:"url,omitempty"`
	Status    string     `json:"status"`
	Expires   *time.Time `json:"expires,omitempty"`
	NextCheck *time.Time `json:"nextCheck,omitempty"`
	Error     string     `json:"error,omitempty"`
	CanRetry  bool       `json:"canRetry,omitempty"`
}

type panelHTTPS struct {
	dir       string
	port      int
	wake      chan struct{}
	challenge atomic.Pointer[http01Response]

	mu      sync.RWMutex
	domain  string
	cert    *tls.Certificate
	running bool
	retry   time.Time
	manual  time.Time
	lastErr string
}

func newPanelHTTPS(dir string, port int) *panelHTTPS {
	m := &panelHTTPS{dir: dir, port: port, wake: make(chan struct{}, 1)}
	var settings httpsSettings
	if err := readJSON(filepath.Join(dir, httpsConfigName), &settings); err != nil {
		if !os.IsNotExist(err) {
			log.Printf("panel HTTPS settings: %v", err)
		}
		return m
	}
	domain, err := panelDomain(settings.Domain)
	if err != nil {
		log.Printf("panel HTTPS settings: %v", err)
		return m
	}
	m.domain = domain
	m.cert = m.loadCertificate(domain)
	return m
}

func (m *panelHTTPS) loadCertificate(domain string) *tls.Certificate {
	if domain == "" {
		return nil
	}
	var files certificateFiles
	if readJSON(filepath.Join(m.dir, httpsCertificateName), &files) != nil {
		return nil
	}
	cert, _ := files.pair(domain)
	return cert
}

func (m *panelHTTPS) configure(input string) error {
	domain, err := panelDomain(input)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if domain == m.domain {
		return nil
	}
	if m.running {
		return errors.New("صدور یا تمدید گواهی در جریان است. پس از پایان آن دوباره تلاش کنید.")
	}
	if err := writeJSON(filepath.Join(m.dir, httpsConfigName), httpsSettings{Domain: domain}); err != nil {
		return errors.New("ذخیرهٔ دامنه روی پنل انجام نشد.")
	}
	m.domain, m.cert = domain, m.loadCertificate(domain)
	m.retry, m.lastErr = time.Time{}, ""
	m.signal()
	return nil
}

func (m *panelHTTPS) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *panelHTTPS) retryIssue() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domain == "" || m.running || m.lastErr == "" {
		return errors.New("در حال حاضر درخواستی برای تلاش دوباره وجود ندارد.")
	}
	now := time.Now()
	if now.Sub(m.manual) < time.Hour {
		return errors.New("تلاش خودکار بعدی را در وضعیت گواهی ببینید.")
	}
	m.manual, m.retry, m.lastErr = now, time.Time{}, ""
	m.signal()
	return nil
}

func renewalDate(cert *tls.Certificate) time.Time {
	start, end := cert.Leaf.NotBefore, cert.Leaf.NotAfter
	return start.Add(end.Sub(start) * 2 / 3)
}

func (m *panelHTTPS) snapshot() httpsStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := httpsStatus{Domain: m.domain, Status: "disabled"}
	if m.domain == "" {
		return s
	}
	s.Status, s.Error = "pending", m.lastErr
	now := time.Now()
	if m.cert != nil {
		s.Expires = &m.cert.Leaf.NotAfter
		if now.Before(m.cert.Leaf.NotAfter) && !now.Before(m.cert.Leaf.NotBefore) {
			host := m.domain
			if m.port != 443 {
				host = net.JoinHostPort(host, strconv.Itoa(m.port))
			}
			s.URL, s.Status = "https://"+host+"/", "active"
			due := renewalDate(m.cert)
			s.NextCheck = &due
		}
	}
	if m.running {
		s.Status, s.NextCheck = "issuing", nil
	} else if m.lastErr != "" {
		s.NextCheck = &m.retry
		s.CanRetry = now.Sub(m.manual) >= time.Hour
		if s.URL == "" {
			s.Status = "failed"
		}
	}
	return s
}

func (m *panelHTTPS) certificateFor(hello *tls.ClientHelloInfo, fallback *tls.Certificate) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert != nil && strings.EqualFold(strings.TrimSuffix(hello.ServerName, "."), m.domain) {
		now := time.Now()
		if !now.Before(m.cert.Leaf.NotBefore) && now.Before(m.cert.Leaf.NotAfter) {
			return m.cert, nil
		}
	}
	return fallback, nil
}

func (m *panelHTTPS) maintain(ctx context.Context, forwardsHTTP func() bool) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		m.checkCertificate(ctx, forwardsHTTP)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-m.wake:
		}
	}
}

func (m *panelHTTPS) checkCertificate(ctx context.Context, forwardsHTTP func() bool) {
	m.mu.Lock()
	now := time.Now()
	domain := m.domain
	if domain == "" || m.running || now.Before(m.retry) || m.cert != nil && now.Before(renewalDate(m.cert)) {
		m.mu.Unlock()
		return
	}
	m.running = true
	m.mu.Unlock()

	order, cancel := context.WithTimeout(ctx, 110*time.Second)
	files, err := m.obtainCertificate(order, domain, forwardsHTTP)
	cancel()
	var pair *tls.Certificate
	if err == nil {
		pair, err = files.pair(domain)
	}
	if err == nil {
		err = writeJSON(filepath.Join(m.dir, httpsCertificateName), files)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.running = false
	if err != nil {
		m.lastErr = err.Error()
		m.retry = time.Now().Add(time.Hour)
		log.Printf("panel HTTPS %s: %v", domain, err)
		return
	}
	m.cert, m.lastErr, m.retry = pair, "", time.Time{}
	log.Printf("panel HTTPS %s: certificate expires %s", domain, pair.Leaf.NotAfter.Format(time.RFC3339))
}
