package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// This local SSH fixture only answers the version request with a fixed string.
func TestRegistrationLoginIsSingleUse(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		raw, e := listener.Accept()
		if e != nil {
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(5 * time.Second))
		srv, channels, requests, e := ssh.NewServerConn(raw, cfg)
		if e != nil {
			return
		}
		defer srv.Close()
		go ssh.DiscardRequests(requests)
		ch, ok := <-channels
		if !ok || ch.ChannelType() != "session" {
			return
		}
		stream, commands, e := ch.Accept()
		if e != nil {
			return
		}
		defer stream.Close()
		req, ok := <-commands
		var cmd struct{ Command string }
		if !ok || req.Type != "exec" || ssh.Unmarshal(req.Payload, &cmd) != nil || cmd.Command != binary+" version" {
			return
		}
		req.Reply(true, nil)
		io.WriteString(stream, version+"\n")
		stream.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		stream.Close()
		srv.Wait()
	}()
	input := serverInput{Host: "127.0.0.1", User: "root", SSHPort: listener.Addr().(*net.TCPAddr).Port, Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	s := input.record()
	conn, _, err := connect(s.target(token(16)), false)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	n := newNode(config{Role: "iran"})
	n.dir = t.TempDir()
	if err := n.saveServer(s, "first", conn); err != nil {
		t.Fatal(err)
	}
	if n.catalog("second")[0].Ready || !n.catalog("first")[0].Ready {
		t.Fatal("incorrect login scope")
	}
	if _, err := n.serverConnection(s, "second", ""); !errors.Is(err, needLogin) {
		t.Fatal("login crossed sessions")
	}
	if _, err := n.serverConnection(s, "first", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := n.serverConnection(s, "first", ""); !errors.Is(err, needLogin) {
		t.Fatal("login was reused")
	}
}

func TestRegistry(t *testing.T) {
	c := config{Role: "iran", IP: "192.0.2.5", Port: 14563}
	n := newNode(c)
	n.dir = t.TempDir()
	input := serverInput{Host: "2001:0db8:0::2", User: "root", SSHPort: 2222, Name: "test", Password: token(32), Fingerprint: "SHA256:fixture"}
	s := input.record()
	if s.ID != serverID("2001:db8::2") || s.Host != "2001:db8::2" {
		t.Fatal("non-canonical server ID")
	}
	if err := n.saveServer(s, "", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(n.serverFile(s.ID))
	if err != nil || strings.Contains(string(raw), input.Password) || strings.Contains(string(raw), "password") {
		t.Fatal("registry persistence")
	}
	other := newNode(c)
	other.dir = n.dir
	if err := other.restore(); err != nil {
		t.Fatal(err)
	}
	rows := other.catalog("test")
	if len(rows) != 1 || rows[0].Count != 0 || len(other.links) > 0 || rows[0].Ready {
		t.Fatal(rows)
	}
	req := tunnelInput{ServerID: s.ID, Kind: directWG, Name: "test", Port: 51820, MTU: 1380, forwardSpec: forwardSpec{Protocol: "both", Ports: examplePorts}}
	if _, err := other.createTunnel(req, "test"); !errors.Is(err, needLogin) {
		t.Fatal(err)
	}
	req.Kind = "bogus"
	if _, err := other.createTunnel(req, "test"); err == nil || errors.Is(err, needLogin) {
		t.Fatal("invalid tunnel type accepted")
	}
	req.Kind = reverseWG
	req.Ports = "51820"
	if _, err := other.createTunnel(req, "test"); err == nil || errors.Is(err, needLogin) {
		t.Fatal("UDP collision accepted")
	}
	other.links["one"] = storedLink{link: link{ID: "one", Host: input.Host, Port: 51820}}
	other.links["two"] = storedLink{link: link{ID: "two", Host: s.Host, Port: 51821}}
	if items := other.catalog("test"); len(items) != 1 || items[0].Count != 2 {
		t.Fatal(items)
	}
	if err := other.removeServer(s.ID); err == nil {
		t.Fatal("removed server in use")
	}
	delete(other.links, "one")
	delete(other.links, "two")
	if err := other.removeServer(s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other.serverFile(s.ID)); !os.IsNotExist(err) {
		t.Fatal("file not deleted")
	}
}

func TestLegacyAndTunnelModes(t *testing.T) {
	var old storedLink
	if err := json.Unmarshal([]byte(`{"id":"0123456789ab","host":"198.51.100.1","port":51820,"ports":"80,443","protocol":"tcp"}`), &old); err != nil {
		t.Fatal(err)
	}
	n := newNode(config{Role: "iran"})
	n.links[old.ID] = old
	rows := n.catalog("")
	if len(rows) != 1 || rows[0].Fingerprint != "" || rows[0].Host != old.Host || rows[0].Count != 1 {
		t.Fatal(rows)
	}
	if old.Ports != "80,443" || !old.initiates("iran") || old.initiates("abroad") {
		t.Fatal("legacy behavior changed")
	}
	if _, err := n.server(rows[0].ID); err == nil {
		t.Fatal("unverified legacy server")
	}
	if !n.conflict(link{Host: old.Host, Port: 51820, Slot: 3, Kind: directWG}) {
		t.Fatal("same peer port permitted")
	}
	if n.conflict(link{Host: "198.51.100.2", Port: 51820, Slot: 4, Kind: directWG}) {
		t.Fatal("independent peer rejected")
	}
	r := link{ID: "reverse", Kind: reverseWG, Host: old.Host, Slot: 5, Port: 51820}
	if r.initiates("iran") || !r.initiates("abroad") || n.conflict(r) {
		t.Fatal("reverse mode")
	}
	n.links[r.ID] = storedLink{link: r}
	if !n.conflict(link{Kind: reverseWG, Port: 51820, Slot: 9, Host: "198.51.100.2"}) {
		t.Fatal("duplicate local UDP listener allowed")
	}
}
