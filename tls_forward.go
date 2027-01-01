package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	wirebinary "encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const tlsIPv6 = "tls-ipv6"
const tlsProtocol = "erfan-tunnel/1"

type tlsLinkConfig struct {
	link
	Enabled     bool
	Certificate []byte
	PrivateKey  []byte
	PeerCert    []byte
	Secret      []byte `json:",omitempty"`
}

type tlsForward struct {
	testOnly bool
	config   tlsLinkConfig
	identity *tls.Config
	ports    forwards
	listener *net.TCPListener
	cancel   context.CancelFunc
	issue    string
	address  string
	online   atomic.Bool
	kind     string
	peerCert []byte
	secret   []byte
	waiting  chan reverseJob
}

func newTunnelCert(host net.IP, usage x509.ExtKeyUsage) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	cert := &x509.Certificate{
		SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	if host != nil {
		cert.IPAddresses = []net.IP{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), nil
}

func newTLSForward(cfg tlsLinkConfig, receiver bool) (*tlsForward, error) {
	pair, err := tls.X509KeyPair(cfg.Certificate, cfg.PrivateKey)
	if err != nil {
		return nil, errors.New("گواهی یا کلید TLS تونل معتبر نیست.")
	}
	peers := x509.NewCertPool()
	if !peers.AppendCertsFromPEM(cfg.PeerCert) {
		return nil, errors.New("گواهی TLS سرور مقابل معتبر نیست.")
	}
	identity := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, NextProtos: []string{tlsProtocol},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != tlsProtocol {
				return errors.New("invalid tunnel protocol")
			}
			return nil
		},
	}
	if cfg.web() {
		identity.NextProtos = []string{"http/1.1"}
		identity.VerifyConnection = nil
	}
	if cfg.reverse() {
		receiver = !receiver
	}
	if receiver {
		identity.ClientAuth = tls.RequireAndVerifyClientCert
		identity.ClientCAs = peers
	} else {
		identity.RootCAs = peers
		identity.ServerName = cfg.Host
		identity.ClientSessionCache = tls.NewLRUClientSessionCache(32)
	}
	return &tlsForward{config: cfg, identity: identity, address: net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), kind: cfg.Kind, peerCert: cfg.PeerCert, secret: cfg.Secret, waiting: make(chan reverseJob)}, nil
}

func publicIPv6(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is6() && validIP(host) && !ip.IsPrivate()
}

func (n *node) tlsFile(id string) string { return filepath.Join(n.dir, id+".tls-link") }

func (n *node) validateTLS(cfg tlsLinkConfig) error {
	if !cfg.stream() || !validID.MatchString(cfg.ID) || !(publicIPv4(cfg.Host) || publicIPv6(cfg.Host)) ||
		(cfg.Kind == tlsIPv6 && !publicIPv6(cfg.Host)) || (cfg.Kind == tlsIPv4 && !publicIPv4(cfg.Host)) || (cfg.plain() && len(cfg.Secret) != 32) ||
		cfg.Port < 1024 || cfg.Port > 65535 || len(cfg.Name) > 128 {
		return errors.New("نشانی عمومی، نام یا پورت تونل TCP معتبر نیست.")
	}
	if n.c.Role == "abroad" && cfg.Ports != "" {
		return errors.New("فوروارد TCP باید از سمت ایران تنظیم شود.")
	}
	return nil
}

// The caller holds n.mu. Persist only after every added listener has bound.
func (n *node) applyTLS(t *tlsForward, cfg tlsLinkConfig, persist bool) error {
	if cfg.Protocol != "" && cfg.Protocol != "tcp" {
		return errors.New("این نوع تونل فقط از TCP پشتیبانی می‌کند.")
	}
	keys, err := cfg.parse(n.c.Port)
	if err != nil {
		return err
	}
	save := func() error {
		if persist {
			return writeJSON(n.tlsFile(cfg.ID), cfg)
		}
		return nil
	}
	if !cfg.Enabled {
		if err := save(); err != nil {
			return err
		}
		t.stop()
		t.config = cfg
		t.issue = ""
		return nil
	}
	if (n.c.Role == "abroad") != cfg.reverse() && t.listener == nil {
		bind := &net.TCPAddr{IP: net.ParseIP(cfg.Host), Port: cfg.Port}
		if cfg.reverse() {
			bind.IP = net.ParseIP(cfg.Source)
			if bind.IP == nil || cfg.Source != n.c.IP {
				return errors.New("آدرس دریافت‌کنندهٔ تونل معکوس معتبر نیست.")
			}
		}
		listener, err := net.ListenTCP("tcp", bind)
		if err != nil {
			return fmt.Errorf("پورت TCP تونل روی سرور دریافت‌کننده در دسترس نیست (%w)", err)
		}
		t.listener = listener
	}
	switch {
	case n.c.Role == "iran":
		path := forwardingPath{listen: "0.0.0.0", remote: "127.0.0.1", dialTCP: t.dialData, usage: n.usage, https: n.https}
		group, err := t.ports.replace(path, keys, save)
		if err != nil {
			if t.cancel == nil && t.listener != nil {
				t.listener.Close()
				t.listener = nil
			}
			return err
		}
		t.ports = group
		if t.cancel == nil {
			ctx, cancel := context.WithCancel(context.Background())
			t.cancel = cancel
			if cfg.reverse() {
				go t.serve(ctx, t.listener, n.c.Port)
			}
			go t.monitor(ctx)
		}
	case t.cancel == nil:
		if err := save(); err != nil {
			if t.listener != nil {
				t.listener.Close()
				t.listener = nil
			}
			return err
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.cancel = cancel
		if cfg.reverse() {
			for range 4 {
				go t.runReverse(ctx, n.c.Port)
			}
		} else if cfg.web() {
			go t.serveWeb(ctx, t.listener, n.c.Port)
		} else {
			go t.serve(ctx, t.listener, n.c.Port)
		}
	default:
		if err := save(); err != nil {
			return err
		}
	}
	t.config = cfg
	t.issue = ""
	return nil
}

func (t *tlsForward) stop() {
	t.ports.close()
	t.ports = nil
	if t.cancel != nil {
		t.cancel()
		t.cancel = nil
	}
	t.online.Store(false)
	if t.listener != nil {
		t.listener.Close()
		t.listener = nil
	}
}

// The TLS endpoint and credentials stay fixed while editing the port list.
func (t *tlsForward) dialData(ctx context.Context, dest string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(dest)
	if err != nil {
		return nil, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	return t.dial(ctx, uint16(p))
}

func (t *tlsForward) dial(ctx context.Context, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if t.reverse() {
		return t.reverseDial(ctx, port)
	}
	c, err := t.outbound(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	c.SetWriteDeadline(deadline)
	if err := writeTarget(c, port); err != nil {
		c.Close()
		return nil, err
	}
	c.SetWriteDeadline(time.Time{})
	return c, nil
}

func writeTarget(c net.Conn, port uint16) error {
	var header [2]byte
	wirebinary.BigEndian.PutUint16(header[:], port)
	_, err := c.Write(header[:])
	return err
}

func (t *tlsForward) check(ctx context.Context) (float64, error) {
	start := time.Now()
	c, err := t.dial(ctx, 0)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var reply [1]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply[0] != 1 {
		return 0, errors.New("پاسخ معتبر از سرور مقابل دریافت نشد.")
	}
	return float64(time.Since(start).Microseconds()) / 1000, nil
}

func (t *tlsForward) monitor(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		_, err := t.check(ctx)
		if ctx.Err() != nil {
			return
		}
		t.online.Store(err == nil)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (t *tlsForward) serve(ctx context.Context, ln *net.TCPListener, panelPort int) {
	for {
		raw, err := ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case tcpSlots <- struct{}{}:
			go func() {
				defer func() { raw.Close(); <-tcpSlots }()
				stop := context.AfterFunc(ctx, func() { raw.Close() })
				defer stop()
				raw.SetDeadline(time.Now().Add(8 * time.Second))
				var c net.Conn = raw
				if t.ssh() {
					var e error
					c, e = t.sshStream(raw, true)
					if e != nil {
						return
					}
				} else if !t.plain() {
					s := tls.Server(raw, t.identity)
					if s.HandshakeContext(ctx) != nil {
						return
					}
					c = s
				}
				defer c.Close()
				if t.authenticate(c, true) != nil {
					return
				}
				if t.reverse() {
					c.SetDeadline(time.Time{})
					t.reverseAccept(ctx, c)
					return
				}
				t.receive(ctx, c, panelPort)
			}()
		default:
			raw.Close()
		}
	}
}

func (t *tlsForward) receive(ctx context.Context, c net.Conn, panelPort int) {
	wait := 8 * time.Second
	if t.reverse() {
		wait = 45 * time.Second
	}
	if t.testOnly {
		wait = benchmarkMethodTimeout
	}
	c.SetDeadline(time.Now().Add(wait))
	var header [2]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return
	}
	port := int(wirebinary.BigEndian.Uint16(header[:]))
	if t.testOnly {
		if port != 0 {
			return
		}
		if _, err := c.Write([]byte{1}); err == nil {
			io.Copy(c, io.LimitReader(c, 80<<10))
		}
		return
	}
	if port == 0 {
		c.Write([]byte{1})
		return
	}
	if port == 22 || port == panelPort || port == 14563 || strconv.Itoa(port) == probePort {
		return
	}
	dialer := net.Dialer{Timeout: 6 * time.Second}
	backend, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return
	}
	defer backend.Close()
	c.SetDeadline(time.Time{})
	relayStream(c, backend)
}

func (n *node) addTLS(cfg tlsLinkConfig) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.validateTLS(cfg); err != nil {
		return err
	}
	if n.tlsLinks[cfg.ID] != nil || n.links[cfg.ID].ID != "" || n.sshForward != nil && n.sshForward.id == cfg.ID {
		return errors.New("شناسهٔ تونل تکراری است.")
	}
	t, err := newTLSForward(cfg, n.c.Role == "abroad")
	if err != nil {
		return err
	}
	if err := n.applyTLS(t, cfg, true); err != nil {
		return err
	}
	n.tlsLinks[cfg.ID] = t
	return nil
}

func (n *node) restoreTLS() error {
	files, err := filepath.Glob(filepath.Join(n.dir, "*.tls-link"))
	if err != nil {
		return err
	}
	for _, file := range files {
		var cfg tlsLinkConfig
		if readJSON(file, &cfg) != nil || n.validateTLS(cfg) != nil || file != n.tlsFile(cfg.ID) || n.links[cfg.ID].ID != "" {
			log.Printf("Ignoring invalid TLS link file: %s", file)
			continue
		}
		t, err := newTLSForward(cfg, n.c.Role == "abroad")
		if err != nil {
			log.Printf("TLS link %s: %v", cfg.ID, err)
			continue
		}
		if err := n.applyTLS(t, cfg, false); err != nil {
			t.issue = err.Error()
		}
		n.tlsLinks[cfg.ID] = t
	}
	return nil
}

func (n *node) setTLSEnabled(id string, enabled bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	t := n.tlsLinks[id]
	if t == nil || n.c.Role != "iran" {
		return errors.New("تونل TCP پیدا نشد.")
	}
	cfg := t.config
	cfg.Enabled = enabled
	return n.applyTLS(t, cfg, true)
}

func (n *node) provisionTLS(s serverRecord, in tunnelInput, session string) (string, error) {
	kind := link{Kind: in.Kind}
	if n.c.Role != "iran" || !(publicIPv6(s.Host) || publicIPv4(s.Host)) || (in.Kind == tlsIPv6 && !publicIPv6(s.Host)) || (in.Kind == tlsIPv4 && !publicIPv4(s.Host)) || (kind.reverse() && !publicIPv4(n.c.IP) && !publicIPv6(n.c.IP)) {
		return "", errors.New("یک سرور خارج با IP عمومی در پنل ایران انتخاب کنید.")
	}
	if in.Protocol != "" && in.Protocol != "tcp" {
		return "", errors.New("این نوع تونل فقط از TCP پشتیبانی می‌کند.")
	}
	conn, err := n.serverConnection(s, session, in.Password)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	clientCert, clientKey, err := newTunnelCert(nil, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return "", err
	}
	endpoint := s.Host
	if kind.reverse() {
		endpoint = n.c.IP
	}
	serverCert, serverKey, err := newTunnelCert(net.ParseIP(endpoint), x509.ExtKeyUsageServerAuth)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = s.Name
	}
	id := fmt.Sprintf("%x", random(6))
	l := link{ID: id, Name: name, Host: s.Host, Port: in.Port, Kind: in.Kind, forwardSpec: in.forwardSpec}
	local := tlsLinkConfig{link: l, Enabled: true, Certificate: clientCert, PrivateKey: clientKey, PeerCert: serverCert}
	remote := tlsLinkConfig{link: l, Enabled: true, Certificate: serverCert, PrivateKey: serverKey, PeerCert: clientCert}
	remote.forwardSpec = forwardSpec{}
	if kind.reverse() {
		local.Certificate, local.PrivateKey, local.PeerCert = serverCert, serverKey, clientCert
		remote.Certificate, remote.PrivateKey, remote.PeerCert = clientCert, clientKey, serverCert
		remote.Host = n.c.IP
		local.Source = n.c.IP
	}
	if kind.plain() {
		local.Secret = random(32)
		remote.Secret = local.Secret
	}
	data, err := json.Marshal(request{Action: "tls-add", TLS: &remote})
	if err != nil {
		return "", err
	}
	prefix := s.prefix() + binary
	out, err := runRemote(conn, prefix+" enroll", bytes.NewReader(data))
	if err != nil {
		if message, ok := strings.CutPrefix(out, "ET_ERROR "); ok && message != "invalid request" {
			return "", errors.New(message)
		}
		return "", errors.New("راه‌اندازی تونل روی سرور خارج انجام نشد. نسخهٔ سرویس مقصد را بررسی کنید.")
	}
	if kind.reverse() {
		if err = n.addTLS(local); err == nil {
			n.mu.Lock()
			t := n.tlsLinks[id]
			n.mu.Unlock()
			_, err = t.check(context.Background())
			if err != nil {
				n.remove(id)
			}
		}
		if err != nil {
			runRemote(conn, prefix+" remove "+id, nil)
			return "", fmt.Errorf("اتصال معکوس برقرار نشد (%w)", err)
		}
		return id, nil
	}
	t, err := newTLSForward(local, false)
	if err == nil {
		_, err = t.check(context.Background())
	}
	if err != nil {
		err = errors.New("اتصال تونل برقرار نشد. دسترسی به پورت TCP مقصد را بررسی کنید.")
	} else {
		err = n.addTLS(local)
	}
	if err != nil {
		if _, rollback := runRemote(conn, prefix+" remove "+id, nil); rollback != nil {
			return "", fmt.Errorf("%w — شناسه برای پاک‌سازی سمت مقابل %s", err, id)
		}
		return "", err
	}
	return id, nil
}
