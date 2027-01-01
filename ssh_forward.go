package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const sshIPv6 = "ssh-ipv6"

// The connection identity is provisioned locally. Panel users can only change
// the forwarded ports and enable or disable the configured connection.
type sshForwardConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	SSHPort     int    `json:"sshPort"`
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
	Enabled     bool   `json:"enabled"`
	forwardSpec
}

type sshForward struct {
	usage    *usageBook
	https    *panelHTTPS
	id       string
	mu       sync.Mutex
	config   sshForwardConfig
	file     string
	ports    forwards
	failure  string
	cancel   context.CancelFunc
	remote   string
	identity ssh.ClientConfig

	sessionMu sync.Mutex
	client    *ssh.Client
}

func (n *node) loadSSHForward() (*sshForward, error) {
	if n.c.Role != "iran" || n.c.Port == 0 {
		return nil, nil
	}
	path := filepath.Join(n.dir, "ssh-forward.json")
	var c sshForwardConfig
	if err := readJSON(path, &c); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	addr, err := netip.ParseAddr(c.Host)
	if err != nil || !addr.Is6() || !validIP(c.Host) || addr.IsPrivate() ||
		!validID.MatchString(c.ID) || n.links[c.ID].ID != "" || n.tlsLinks[c.ID] != nil ||
		!userPattern.MatchString(c.User) || c.SSHPort < 1 || c.SSHPort > 65535 ||
		c.Name == "" || len(c.Name) > 128 || c.Fingerprint == "" {
		return nil, errors.New("invalid IPv6 SSH forward configuration")
	}
	raw, err := os.ReadFile(filepath.Join(n.dir, "ssh-forward.key"))
	if err != nil {
		return nil, err
	}
	key, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("parse SSH forwarding key: %w", err)
	}
	t := &sshForward{id: c.ID, config: c, file: path, remote: net.JoinHostPort(addr.String(), strconv.Itoa(c.SSHPort)), usage: n.usage, https: n.https}
	t.identity = ssh.ClientConfig{
		User: c.User,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != c.Fingerprint {
				return errors.New("SSH host key fingerprint changed")
			}
			return nil
		},
	}
	if err := t.apply(c.forwardSpec, c.Enabled, n.c.Port, false); err != nil {
		t.failure = err.Error()
	}
	return t, nil
}

func (t *sshForward) stop() {
	if t.cancel != nil {
		t.cancel()
		t.cancel = nil
	}
	t.ports.close()
	t.ports = nil
	t.sessionMu.Lock()
	client := t.client
	t.client = nil
	t.sessionMu.Unlock()
	if client != nil {
		client.Close()
	}
}

// Caller holds t.mu, or is applying the configuration before serving requests.
func (t *sshForward) apply(spec forwardSpec, enabled bool, panelPort int, persist bool) error {
	if spec.Protocol != "" && spec.Protocol != "tcp" {
		return errors.New("تونل SSH فقط از TCP پشتیبانی می‌کند.")
	}
	keys, err := spec.parse(panelPort)
	if err != nil {
		return err
	}
	next := t.config
	next.Enabled, next.forwardSpec = enabled, spec
	save := func() error {
		if persist {
			return writeJSON(t.file, next)
		}
		return nil
	}
	if enabled {
		// IPv4 ingress remains local to the panel host. The SSH hop is IPv6.
		path := forwardingPath{listen: "0.0.0.0", remote: "127.0.0.1", dialTCP: t.dial, usage: t.usage, https: t.https}
		group, err := t.ports.replace(path, keys, save)
		if err != nil {
			return err
		}
		t.ports = group
		if t.cancel == nil {
			ctx, cancel := context.WithCancel(context.Background())
			t.cancel = cancel
			go t.reconnect(ctx)
		}
	} else {
		if err := save(); err != nil {
			return err
		}
		t.stop()
	}
	t.config = next
	t.failure = ""
	return nil
}

func (t *sshForward) editPorts(spec forwardSpec, panelPort int) error {
	return t.edit(spec, "", panelPort)
}

func (t *sshForward) edit(spec forwardSpec, name string, panelPort int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	previous := t.config.Name
	if name != "" {
		t.config.Name = name
	}
	if err := t.apply(spec, t.config.Enabled, panelPort, true); err != nil {
		t.config.Name = previous
		return err
	}
	return nil
}

func (t *sshForward) setEnabled(enabled bool, panelPort int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.apply(t.config.forwardSpec, enabled, panelPort, true)
}

func (t *sshForward) view() status {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sessionMu.Lock()
	connected := t.client != nil
	t.sessionMu.Unlock()
	c := t.config
	return status{
		link:     link{ID: c.ID, Name: c.Name, Host: c.Host, Kind: sshIPv6, Port: c.SSHPort, forwardSpec: c.forwardSpec},
		ServerID: serverID(c.Host), Enabled: c.Enabled, Connected: connected, ForwardIssue: t.failure,
	}
}

func (t *sshForward) dial(ctx context.Context, dest string) (net.Conn, error) {
	t.sessionMu.Lock()
	client := t.client
	t.sessionMu.Unlock()
	if client == nil {
		return nil, errors.New("SSH transport is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return client.DialContext(ctx, "tcp", dest)
}

func (t *sshForward) reconnect(ctx context.Context) {
	for ctx.Err() == nil {
		t.connect(ctx)
		timer := time.NewTimer(3 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (t *sshForward) connect(ctx context.Context) {
	dialer := net.Dialer{Timeout: 8 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp6", t.remote)
	if err != nil {
		return
	}
	defer raw.Close()
	cancel := context.AfterFunc(ctx, func() { raw.Close() })
	defer cancel()
	raw.SetDeadline(time.Now().Add(12 * time.Second))
	conn, channels, requests, err := ssh.NewClientConn(raw, t.remote, &t.identity)
	if err != nil {
		return
	}
	raw.SetDeadline(time.Time{})
	client := ssh.NewClient(conn, channels, requests)
	defer client.Close()
	t.sessionMu.Lock()
	if ctx.Err() != nil {
		t.sessionMu.Unlock()
		return
	}
	t.client = client
	t.sessionMu.Unlock()
	defer func() {
		t.sessionMu.Lock()
		if t.client == client {
			t.client = nil
		}
		t.sessionMu.Unlock()
	}()
	done := make(chan struct{})
	go func() { client.Wait(); close(done) }()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			// A read deadline bounds an unresponsive SSH connection even when
			// the TCP stack has not reported that the peer is unreachable.
			raw.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			raw.SetReadDeadline(time.Time{})
			if err != nil {
				return
			}
		}
	}
}
