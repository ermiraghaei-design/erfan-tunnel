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
	"slices"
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
	Domain   string `json:"domain"`
	Method   string `json:"method,omitempty"`
	Zone     string `json:"zone,omitempty"`
	ArvanKey string `json:"arvanKey,omitempty"`
	Wildcard bool   `json:"wildcard,omitempty"`
}

func (s httpsSettings) wildcardZone() string {
	if s.Method == "dns-01" && s.Wildcard {
		return s.Zone
	}
	return ""
}

func (s httpsSettings) coversScope(cert *tls.Certificate) bool {
	if cert == nil {
		return false
	}
	zone := s.wildcardZone()
	return zone == "" || slices.Contains(cert.Leaf.DNSNames, zone) && slices.Contains(cert.Leaf.DNSNames, "*."+zone)
}

type certificateFiles struct {
	Domain      string
	Certificate []byte
	Key         []byte
}

func (c certificateFiles) pair(domain string) (*tls.Certificate, error) {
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
	Domain     string     `json:"domain"`
	URL        string     `json:"url,omitempty"`
	Status     string     `json:"status"`
	Expires    *time.Time `json:"expires,omitempty"`
	NextCheck  *time.Time `json:"nextCheck,omitempty"`
	Error      string     `json:"error,omitempty"`
	CanRetry   bool       `json:"canRetry,omitempty"`
	Method     string     `json:"method,omitempty"`
	Zone       string     `json:"zone,omitempty"`
	ArvanReady bool       `json:"arvanReady,omitempty"`
	Wildcard   bool       `json:"wildcard,omitempty"`
	Names      []string   `json:"names,omitempty"`
}

type panelHTTPS struct {
	dir       string
	port      int
	wake      chan struct{}
	challenge atomic.Pointer[http01Response]

	mu       sync.RWMutex
	settings httpsSettings
	cert     *tls.Certificate
	running  bool
	retry    time.Time
	manual   time.Time
	lastErr  string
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
	settings.Domain = domain
	if settings.Method == "" {
		settings.Method = "http-01"
	}
	m.settings = settings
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

func (m *panelHTTPS) configure(next httpsSettings) error {
	domain, err := panelDomain(next.Domain)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next.Domain = domain
	if next.Method == "" {
		next.Method = "http-01"
		if domain == m.settings.Domain && m.settings.Method != "" {
			next.Method = m.settings.Method
		}
	}
	switch {
	case domain == "" || next.Method == "http-01":
		next = httpsSettings{Domain: domain, Method: "http-01"}
	case next.Method == "dns-01":
		zone, err := panelDomain(next.Zone)
		if err != nil || zone == "" || domain != zone && !strings.HasSuffix(domain, "."+zone) {
			return errors.New("زون آروان باید خود دامنه یا زون بالادستی آن باشد.")
		}
		next.Zone = zone
		if next.Wildcard && domain != zone && strings.Contains(strings.TrimSuffix(domain, "."+zone), ".") {
			return errors.New("برای گواهی وایلدکارد، دامنهٔ پنل باید خود زون یا زیردامنهٔ یک‌سطحی آن باشد.")
		}
		next.ArvanKey = strings.TrimSpace(next.ArvanKey)
		if len(next.ArvanKey) > 512 || strings.ContainsAny(next.ArvanKey, "\r\n") {
			return errors.New("کلید API آروان معتبر نیست.")
		}
		if next.ArvanKey == "" && zone == m.settings.Zone {
			next.ArvanKey = m.settings.ArvanKey
		}
	default:
		return errors.New("روش اعتبارسنجی دامنه معتبر نیست.")
	}
	if next == m.settings {
		return nil
	}
	if m.running {
		return errors.New("صدور یا تمدید گواهی در جریان است. پس از پایان آن دوباره تلاش کنید.")
	}
	if err := writeJSON(filepath.Join(m.dir, httpsConfigName), next); err != nil {
		return errors.New("ذخیرهٔ دامنه روی پنل انجام نشد.")
	}
	m.settings, m.cert = next, m.loadCertificate(domain)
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
	if m.settings.Domain == "" || m.running || m.lastErr == "" {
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
	s := httpsStatus{
		Domain: m.settings.Domain, Status: "disabled", Method: m.settings.Method,
		Zone: m.settings.Zone, ArvanReady: m.settings.ArvanKey != "", Wildcard: m.settings.Wildcard,
	}
	if s.Domain == "" {
		return s
	}
	s.Status, s.Error = "pending", m.lastErr
	now := time.Now()
	if m.cert != nil {
		s.Expires = &m.cert.Leaf.NotAfter
		s.Names = m.cert.Leaf.DNSNames
		if now.Before(m.cert.Leaf.NotAfter) && !now.Before(m.cert.Leaf.NotBefore) {
			host := s.Domain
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
	} else if m.settings.Method == "dns-01" && !s.ArvanReady {
		s.NextCheck = nil
		if s.URL == "" {
			s.Status = "dns-key"
		}
	}
	return s
}

func (m *panelHTTPS) certificateFor(hello *tls.ClientHelloInfo, fallback *tls.Certificate) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return fallback, nil
	}
	host := strings.TrimSuffix(hello.ServerName, ".")
	allowed := strings.EqualFold(host, m.settings.Domain) ||
		m.settings.wildcardZone() != "" && m.settings.coversScope(m.cert) && m.cert.Leaf.VerifyHostname(host) == nil
	now := time.Now()
	if allowed && !now.Before(m.cert.Leaf.NotBefore) && now.Before(m.cert.Leaf.NotAfter) {
		return m.cert, nil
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
	settings := m.settings
	domain := settings.Domain
	if domain == "" || m.running || now.Before(m.retry) || settings.coversScope(m.cert) && now.Before(renewalDate(m.cert)) ||
		settings.Method == "dns-01" && settings.ArvanKey == "" {
		m.mu.Unlock()
		return
	}
	m.running = true
	m.mu.Unlock()

	timeout := 110 * time.Second
	if settings.Method == "dns-01" {
		timeout = 5 * time.Minute
	}
	order, cancel := context.WithTimeout(ctx, timeout)
	var files certificateFiles
	var err error
	if settings.Method == "dns-01" {
		files, err = m.obtainArvanCertificate(order, settings)
	} else {
		files, err = m.obtainCertificate(order, domain, forwardsHTTP)
	}
	cancel()
	var pair *tls.Certificate
	if err == nil {
		pair, err = files.pair(domain)
		if err == nil && !settings.coversScope(pair) {
			err = errors.New("گواهی صادرشده تمام نام‌های درخواستی را پوشش نمی‌دهد.")
		}
	}
	if err == nil {
		err = writeJSON(filepath.Join(m.dir, httpsCertificateName), files)
	}
	if err == nil && settings.Method == "dns-01" {
		os.Remove(filepath.Join(m.dir, dnsOrderFile(settings.wildcardZone())))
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
