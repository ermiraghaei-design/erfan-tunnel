package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/websocket"
)

const (
	tlsIPv4      = "tls-ipv4"
	tlsReverse   = "tls-reverse"
	sshDirect    = "ssh-direct"
	sshReverse   = "ssh-reverse"
	httpConnect  = "http-connect"
	httpsConnect = "https-connect"
	ws           = "ws"
	wss          = "wss"
	rawTCP       = "tcp"
)

func (l link) stream() bool {
	switch l.Kind {
	case tlsIPv4, tlsIPv6, tlsReverse, sshDirect, sshReverse, httpConnect, httpsConnect, ws, wss, rawTCP:
		return true
	}
	return false
}
func (l link) reverse() bool { return l.Kind == tlsReverse || l.Kind == sshReverse }
func (l link) plain() bool   { return l.Kind == httpConnect || l.Kind == ws || l.Kind == rawTCP }
func (l link) web() bool {
	return l.Kind == ws || l.Kind == wss || l.Kind == httpConnect || l.Kind == httpsConnect
}
func (l link) ssh() bool            { return l.Kind == sshDirect || l.Kind == sshReverse }
func (t *tlsForward) plain() bool   { return link{Kind: t.kind}.plain() }
func (t *tlsForward) ssh() bool     { return link{Kind: t.kind}.ssh() }
func (t *tlsForward) web() bool     { return link{Kind: t.kind}.web() }
func (t *tlsForward) reverse() bool { return link{Kind: t.kind}.reverse() }

// A plain TCP stream is authenticated at connection setup. The application
// payload itself is cleartext. TLS and SSH use their own pinned peer keys.
func (t *tlsForward) authenticate(c net.Conn, server bool) error {
	if !t.plain() {
		return nil
	}
	nonce := make([]byte, 32)
	if server {
		nonce = random(32)
		if _, err := c.Write(nonce); err != nil {
			return err
		}
	} else if _, err := io.ReadFull(c, nonce); err != nil {
		return err
	}
	h := hmac.New(sha256.New, t.secret)
	h.Write([]byte(t.kind))
	h.Write(nonce)
	proof := h.Sum(nil)
	if !server {
		_, err := c.Write(proof)
		return err
	}
	received := make([]byte, len(proof))
	if _, err := io.ReadFull(c, received); err != nil {
		return err
	}
	if !hmac.Equal(received, proof) {
		return errors.New("unverified tunnel peer")
	}
	return nil
}

type sshStream struct {
	net.Conn
	ssh.Channel
	transport ssh.Conn
}

func (s *sshStream) Read(p []byte) (int, error)  { return s.Channel.Read(p) }
func (s *sshStream) Write(p []byte) (int, error) { return s.Channel.Write(p) }
func (s *sshStream) Close() error                { return s.transport.Close() }

// Dedicated SSH connections expose just the forwarding channel. The server
// never accepts shell, exec, agent, or arbitrary destination requests.
func (t *tlsForward) sshStream(raw net.Conn, server bool) (net.Conn, error) {
	signer, err := ssh.NewSignerFromKey(t.identity.Certificates[0].PrivateKey)
	if err != nil {
		return nil, err
	}
	peer, _ := pem.Decode(t.peerCert)
	if peer == nil {
		return nil, errors.New("missing peer key")
	}
	cert, err := x509.ParseCertificate(peer.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := ssh.NewPublicKey(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	var conn ssh.Conn
	var stream ssh.Channel
	var requests <-chan *ssh.Request
	if server {
		cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, candidate ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "erfan-tunnel" || !bytes.Equal(candidate.Marshal(), key.Marshal()) {
				return nil, errors.New("unauthorized SSH peer")
			}
			return &ssh.Permissions{}, nil
		}}
		cfg.AddHostKey(signer)
		var channels <-chan ssh.NewChannel
		conn, channels, requests, err = ssh.NewServerConn(raw, cfg)
		if err != nil {
			return nil, err
		}
		go ssh.DiscardRequests(requests)
		ch, ok := <-channels
		if !ok || ch.ChannelType() != "erfan-forward" {
			conn.Close()
			return nil, errors.New("invalid SSH channel")
		}
		stream, requests, err = ch.Accept()
	} else {
		cfg := &ssh.ClientConfig{User: "erfan-tunnel", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(key)}
		var channels <-chan ssh.NewChannel
		conn, channels, requests, err = ssh.NewClientConn(raw, t.address, cfg)
		if err != nil {
			return nil, err
		}
		go ssh.DiscardRequests(requests)
		go func() {
			for ch := range channels {
				ch.Reject(ssh.Prohibited, "forwarding channel only")
			}
		}()
		stream, requests, err = conn.OpenChannel("erfan-forward", nil)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	go ssh.DiscardRequests(requests)
	return &sshStream{Conn: raw, Channel: stream, transport: conn}, nil
}

func (t *tlsForward) outbound(ctx context.Context) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 6 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", t.address)
	if err != nil {
		if t.testOnly {
			return nil, &benchmarkError{"اتصال TCP به پورت آزمایشی", err}
		}
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	var c net.Conn = raw
	phase := "دست‌دهی TLS پس از اتصال TCP"
	switch {
	case t.ssh():
		phase = "دست‌دهی SSH پس از اتصال TCP"
		c, err = t.sshStream(raw, false)
	case !t.plain():
		client := tls.Client(raw, t.identity)
		err = client.HandshakeContext(ctx)
		c = client
	}
	if err == nil && t.web() {
		phase = "تأیید درخواست HTTP CONNECT"
		if t.kind == ws || t.kind == wss {
			phase = "ارتقای اتصال HTTP به WebSocket"
		}
		c, err = t.webClient(c)
	}
	if err == nil {
		phase = "تأیید هویت مسیر آزمایشی"
		err = t.authenticate(c, false)
	}
	if err != nil {
		raw.Close()
		if t.testOnly {
			return nil, &benchmarkError{phase, err}
		}
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	return c, nil
}

func (t *tlsForward) webClient(raw net.Conn) (net.Conn, error) {
	if t.kind == ws || t.kind == wss {
		conf, err := websocket.NewConfig(t.kind+"://"+t.address+"/tunnel", "http://"+t.address)
		if err != nil {
			return nil, err
		}
		c, err := websocket.NewClient(conf, raw)
		if err != nil {
			return nil, err
		}
		c.PayloadType = websocket.BinaryFrame
		return c, nil
	}
	if _, err := fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", t.address, t.address); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(io.LimitReader(raw, 8192))
	r, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("CONNECT rejected with HTTP %d", r.StatusCode)
	}
	if reader.Buffered() != 0 {
		return &bufferedConn{Conn: raw, reader: reader}, nil
	}
	return raw, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader.Buffered() > 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

func (t *tlsForward) serveWeb(ctx context.Context, listener *net.TCPListener, panelPort int) {
	var ln net.Listener = listener
	if !t.plain() {
		ln = tls.NewListener(listener, t.identity)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != t.address {
			http.Error(w, "Bad request", 400)
			return
		}
		serve := func(c net.Conn) {
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			c.SetDeadline(time.Now().Add(8 * time.Second))
			if t.authenticate(c, true) == nil {
				t.receive(ctx, c, panelPort)
			}
		}
		if t.kind == ws || t.kind == wss {
			if r.Method != "GET" || r.URL.Path != "/tunnel" {
				http.NotFound(w, r)
				return
			}
			websocket.Server{Handler: func(c *websocket.Conn) { c.PayloadType = websocket.BinaryFrame; serve(c) }}.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", 405)
			return
		}
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := b.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if err := b.Flush(); err != nil {
			return
		}
		serve(&bufferedConn{Conn: c, reader: b.Reader})
	})
	s := http.Server{Handler: handler, ReadHeaderTimeout: 6 * time.Second, MaxHeaderBytes: 8192, IdleTimeout: 8 * time.Second}
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	s.Serve(ln)
}

func (t *tlsForward) runReverse(ctx context.Context, panelPort int) {
	for ctx.Err() == nil {
		base, cancel := context.WithTimeout(ctx, 10*time.Second)
		c, err := t.outbound(base)
		cancel()
		if err == nil {
			stop := context.AfterFunc(ctx, func() { c.Close() })
			t.receive(ctx, c, panelPort)
			stop()
			c.Close()
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// The outside peer initiates the connection. Iran accepts only authenticated
// sessions and assigns each one to a local TCP connection or a health check.
func (t *tlsForward) reverseAccept(ctx context.Context, c net.Conn) {
	defer c.Close()
	cmd := make(chan uint16, 1)
	job := reverseJob{port: cmd, result: make(chan net.Conn), done: make(chan struct{})}
	select {
	case t.waiting <- job:
	case <-ctx.Done():
		return
	case <-time.After(25 * time.Second):
		return
	}
	select {
	case port := <-cmd:
		if err := writeTarget(c, port); err != nil {
			close(job.result)
			return
		}
		select {
		case job.result <- c:
		case <-ctx.Done():
			return
		case <-time.After(8 * time.Second):
			return
		}
		select {
		case <-job.done:
		case <-ctx.Done():
		}
	case <-ctx.Done():
		return
	case <-time.After(25 * time.Second):
		return
	}
}

type reverseJob struct {
	port   chan uint16
	result chan net.Conn
	done   chan struct{}
}

func (t *tlsForward) reverseDial(ctx context.Context, port uint16) (net.Conn, error) {
	select {
	case job := <-t.waiting:
		job.port <- port
		select {
		case c := <-job.result:
			if c == nil {
				return nil, io.EOF
			}
			return &reverseStream{Conn: c, done: job.done}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type reverseStream struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *reverseStream) Close() error { c.once.Do(func() { close(c.done) }); return c.Conn.Close() }
