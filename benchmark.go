package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var errUnsupported = errors.New("test peer not supported")

const benchmarkMethodTimeout = 16 * time.Second

type benchmarkError struct {
	phase string
	err   error
}

func (e *benchmarkError) Error() string {
	var timeout net.Error
	if errors.Is(e.err, context.DeadlineExceeded) || errors.As(e.err, &timeout) && timeout.Timeout() {
		return e.phase + " · مهلت تمام شد."
	}
	return e.phase + " · ناموفق بود."
}

func (e *benchmarkError) Unwrap() error { return e.err }

// Each run owns a short-lived SSH session and a pair of disposable endpoints.
// The helper has no access to the panel's link registry or forwarded ports.
type benchmarkRequest struct {
	Kind, Source, Host string
	Port               int
	ID                 string
	Slot               int
	PeerKey            string
	Stream             *tlsLinkConfig
	Token              []byte
}
type benchmarkReady struct {
	Port, WirePort int
	PeerKey        string
	Error          string
}
type benchmarkEndpoint struct {
	listen      *net.TCPListener
	stream      *tlsForward
	wire        *storedLink
	packets     *packetProbe
	reservation *net.UDPConn
	role        string
	port        int
}

func (e *benchmarkEndpoint) close() {
	if e.listen != nil {
		e.listen.Close()
	}
	if e.reservation != nil {
		e.reservation.Close()
	}
	if e.packets != nil {
		e.packets.close()
	}
	if e.wire != nil {
		down(*e.wire)
	}
}

func (e *benchmarkEndpoint) bind(host string) error {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(host)})
	if err != nil {
		return err
	}
	e.listen = ln
	e.port = ln.Addr().(*net.TCPAddr).Port
	return nil
}

func (e *benchmarkEndpoint) serveStream(ctx context.Context, cfg tlsLinkConfig) error {
	t, err := newTLSForward(cfg, e.role == "abroad")
	if err != nil {
		return err
	}
	t.testOnly = true
	e.stream = t
	if e.listen != nil {
		if cfg.web() {
			go t.serveWeb(ctx, e.listen, 0)
		} else {
			go t.serve(ctx, e.listen, 0)
		}
	} else if cfg.reverse() {
		go t.runReverse(ctx, 0)
	}
	return nil
}

func (e *benchmarkEndpoint) setupWG(req benchmarkRequest, private wgtypes.Key) error {
	s := storedLink{link: link{ID: req.ID, Kind: req.Kind, Host: req.Host, Port: req.Port, Slot: req.Slot, MTU: 1380, PeerKey: req.PeerKey}, PrivateKey: private.String()}
	if !validID.MatchString(s.ID) || s.Slot < 0 || s.Slot >= 16384 {
		return errUnsupported
	}
	keepalive := 2 * time.Second
	if s.Kind == reverseWG {
		// In reverse mode the peer waits for the panel to install its public
		// key before sending the first handshake.
		keepalive = 0
	}
	if err := upWire(s, e.role, keepalive); err != nil {
		return err
	}
	e.wire = &s
	if !s.initiates(e.role) {
		port, err := wirePort(s.dev())
		if err != nil {
			return err
		}
		e.port = port
	}
	return nil
}

func benchmarkPeer() error {
	if os.Geteuid() != 0 {
		return errUnsupported
	}
	var req benchmarkRequest
	input := bufio.NewReader(io.LimitReader(os.Stdin, 16384))
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(&req); err != nil {
		return err
	}
	l := link{Kind: req.Kind, Host: req.Host, Source: req.Source, Port: req.Port}
	if !validIP(req.Host) || !validIP(req.Source) || len(req.Token) != 32 {
		return errUnsupported
	}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	e := benchmarkEndpoint{role: "abroad"}
	defer e.close()
	var reply benchmarkReady
	var err error
	switch {
	case l.stream() && req.Stream != nil && req.Stream.Kind == l.Kind:
		if !l.reverse() {
			err = e.bind(req.Source)
			req.Stream.Port = e.port
		}
		if err == nil {
			err = e.serveStream(ctx, *req.Stream)
		}
	case l.isLocal():
		if req.Port <= 1024 || req.Port > 65535 {
			return errUnsupported
		}
		e.reservation, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(req.Source), Port: req.Port})
		if err == nil {
			e.packets, err = openPacketProbe(l, req.Token)
		}
		if err == nil {
			go e.packets.echo(ctx)
		}
	case l.Kind == directWG || l.Kind == reverseWG:
		var key wgtypes.Key
		key, err = wgtypes.GeneratePrivateKey()
		if err == nil {
			err = e.setupWG(req, key)
		}
		if err == nil {
			reply.PeerKey = key.PublicKey().String()
			local, remote := e.wire.ips("abroad")
			var ln *net.UDPConn
			ln, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(local)})
			if err == nil {
				defer ln.Close()
				reply.Port = ln.LocalAddr().(*net.UDPAddr).Port
				go echoUDP(ln, remote, req.Token)
			}
		}
	default:
		err = errUnsupported
	}
	if err != nil {
		reply.Error = err.Error()
	}
	reply.WirePort = e.port
	if reply.Port == 0 {
		reply.Port = e.port
	}
	if err := json.NewEncoder(os.Stdout).Encode(reply); err != nil {
		return err
	}
	if reply.Error != "" {
		return nil
	}
	go func() {
		defer cancel()
		if l.Kind == reverseWG {
			var ready bool
			if err := decoder.Decode(&ready); err != nil || !ready {
				return
			}
			if err := startWireHandshake(*e.wire); err != nil {
				return
			}
		}
		io.Copy(io.Discard, input)
	}()
	<-ctx.Done()
	return nil
}

func echoUDP(c *net.UDPConn, remote string, secret []byte) {
	buf := make([]byte, 1400)
	for {
		n, a, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if a.IP.String() == remote && bytes.HasPrefix(buf[:n], secret) {
			c.WriteToUDP(buf[:n], a)
		}
	}
}

func runSample(ctx context.Context, conn *ssh.Client, prefix string, l link, row *resultRow) error {
	req := benchmarkRequest{Kind: l.Kind, Host: l.Source, Source: l.Host, Token: random(32), ID: hex.EncodeToString(random(6))}
	e := benchmarkEndpoint{role: "iran"}
	defer e.close()
	var local tlsLinkConfig
	var key wgtypes.Key
	var err error
	switch {
	case l.stream():
		host := l.Host
		if l.reverse() {
			host = l.Source
			if err = e.bind(host); err != nil {
				return err
			}
			l.Port = e.port
		}
		cert, priv, err := newTunnelCert(net.ParseIP(host), x509.ExtKeyUsageServerAuth)
		if err != nil {
			return err
		}
		client, clientKey, err := newTunnelCert(nil, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return err
		}
		local = tlsLinkConfig{link: l, Certificate: client, PrivateKey: clientKey, PeerCert: cert, Secret: req.Token}
		remote := tlsLinkConfig{link: l, Certificate: cert, PrivateKey: priv, PeerCert: client, Secret: req.Token}
		if l.reverse() {
			local, remote = remote, local
			remote.Host = l.Source
			if err = e.serveStream(ctx, local); err != nil {
				return err
			}
		}
		req.Stream = &remote
	case l.isLocal():
		e.reservation, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(l.Source)})
		if err != nil {
			return err
		}
		l.Port = e.reservation.LocalAddr().(*net.UDPAddr).Port
		req.Port = l.Port
		e.packets, err = openPacketProbe(l, req.Token)
		if err != nil {
			return err
		}
	default:
		key, err = wgtypes.GeneratePrivateKey()
		if err != nil {
			return err
		}
		req.PeerKey = key.PublicKey().String()
		req.Slot = int(req.Token[0])*64 + int(req.Token[1])%64
		if l.Kind == reverseWG {
			peer, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				return err
			}
			// Reserve the kernel's UDP port before the remote peer starts.
			localKey := benchmarkRequest{Kind: l.Kind, ID: req.ID, Host: l.Host, Slot: req.Slot, PeerKey: peer.PublicKey().String()}
			if err = e.setupWG(localKey, key); err != nil {
				return err
			}
			req.Port = e.port
		}
	}
	session, err := conn.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	stop := context.AfterFunc(ctx, func() { session.Close() })
	defer stop()
	input, err := session.StdinPipe()
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := session.StdoutPipe()
	if err != nil {
		return err
	}
	if err = session.Start(prefix + binary + " benchmark-peer"); err != nil {
		return errUnsupported
	}
	if err = json.NewEncoder(input).Encode(req); err != nil {
		return err
	}
	var ready benchmarkReady
	if err = json.NewDecoder(io.LimitReader(output, 8192)).Decode(&ready); err != nil {
		if ctx.Err() != nil {
			return &benchmarkError{"پاسخ راه‌اندازی آزمون از مقصد", ctx.Err()}
		}
		return errUnsupported
	}
	if ready.Error != "" {
		return &benchmarkError{"راه‌اندازی مسیر آزمایشی در مقصد", errors.New(ready.Error)}
	}
	switch {
	case l.stream():
		if !l.reverse() {
			local.Port = ready.Port
			if err = e.serveStream(ctx, local); err != nil {
				return err
			}
		}
		return sampleStream(ctx, e.stream, row)
	case l.isLocal():
		return e.packets.measure(ctx, row)
	default:
		if l.Kind == reverseWG {
			if err = updateWirePeer(*e.wire, ready.PeerKey); err != nil {
				return err
			}
			if err = json.NewEncoder(input).Encode(true); err != nil {
				return &benchmarkError{"اعلام آمادگی به سرور خارج", err}
			}
		} else {
			if err = e.setupWG(benchmarkRequest{Kind: l.Kind, ID: req.ID, Host: l.Host, Port: ready.WirePort, Slot: req.Slot, PeerKey: ready.PeerKey}, key); err != nil {
				return err
			}
		}
		return e.measureWire(ctx, ready.Port, req.Token, row)
	}
}

func (e *benchmarkEndpoint) measureWire(ctx context.Context, port int, nonce []byte, row *resultRow) error {
	handshake, done := context.WithTimeout(ctx, 6*time.Second)
	err := awaitWireHandshake(handshake, e.wire.dev())
	done()
	if err != nil {
		return &benchmarkError{"دست‌دهی WireGuard روی پورت UDP آزمایشی", err}
	}
	a, b := e.wire.ips("iran")
	dial := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(a)}}
	bindDevice(&dial, e.wire.dev())
	c, err := dial.DialContext(ctx, "udp4", net.JoinHostPort(b, fmt.Sprint(port)))
	if err != nil {
		return &benchmarkError{"باز کردن سوکت آزمایشی داخل WireGuard", err}
	}
	defer c.Close()
	return measureDatagrams(ctx, c, nonce, row)
}

func sampleStream(ctx context.Context, t *tlsForward, row *resultRow) error {
	c, err := t.dial(ctx, 0)
	if err != nil {
		var phase *benchmarkError
		if errors.As(err, &phase) {
			return err
		}
		if t.reverse() {
			return &benchmarkError{"دریافت اتصال معکوس تأییدشده از سرور خارج", err}
		}
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	var ready [1]byte
	if _, err = io.ReadFull(c, ready[:]); err != nil {
		return &benchmarkError{"دریافت پاسخ اولیه از مسیر آزمایشی", err}
	}
	if ready[0] != 1 {
		return &benchmarkError{"اعتبارسنجی پاسخ اولیه", errUnsupported}
	}
	for i := 0; i < sampleCount+1; i++ {
		size := 1024
		phase := "تبادل بستهٔ آزمایشی"
		timeout := 2 * time.Second
		if i == sampleCount {
			size = 65536
			phase = "انتقال ۶۴ کیلوبایت برای سنجش سرعت"
			timeout = 7 * time.Second
		}
		c.SetDeadline(time.Now().Add(timeout))
		b := random(size)
		reply := make([]byte, size)
		start := time.Now()
		if _, err = c.Write(b); err != nil {
			return &benchmarkError{phase, err}
		}
		if _, err = io.ReadFull(c, reply); err != nil {
			return &benchmarkError{phase, err}
		}
		if !bytes.Equal(b, reply) {
			return &benchmarkError{"اعتبارسنجی دادهٔ برگشتی", errUnsupported}
		}
		if i == sampleCount {
			row.Mbps = float64(size) * 16 / time.Since(start).Seconds() / 1e6
		} else {
			row.Success++
			row.RTT += float64(time.Since(start).Microseconds()) / 1000
		}
	}
	return nil
}

func measureDatagrams(ctx context.Context, c net.Conn, secret []byte, row *resultRow) error {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	buf := make([]byte, 1400)
	for i := 0; i < sampleCount; i++ {
		b := append(secret, random(1024)...)
		start := time.Now()
		c.SetDeadline(start.Add(1200 * time.Millisecond))
		if _, err := c.Write(b); err != nil {
			return err
		}
		if n, err := c.Read(buf); err == nil && bytes.Equal(buf[:n], b) {
			row.Success++
			row.RTT += float64(time.Since(start).Microseconds()) / 1000
		}
	}
	if row.Success == 0 {
		return &benchmarkError{"دریافت بستهٔ آزمایشی از داخل تونل UDP", context.DeadlineExceeded}
	}
	start := time.Now()
	for i := 0; i < 48; i++ {
		b := append(secret, random(1024)...)
		if _, err := c.Write(b); err != nil {
			return err
		}
	}
	c.SetReadDeadline(time.Now().Add(1700 * time.Millisecond))
	for i := 0; i < 48; i++ {
		n, err := c.Read(buf)
		if err != nil || !bytes.HasPrefix(buf[:n], secret) {
			return errors.New("incomplete sample")
		}
	}
	row.Mbps = float64(48*1024*16) / time.Since(start).Seconds() / 1e6
	return nil
}
