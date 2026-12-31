package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSavedSSHCredential(t *testing.T) {
	n := newNode(config{Role: "iran", IP: "192.0.2.1", Port: 14563})
	n.dir = t.TempDir()
	s := serverInput{Host: "192.0.2.5", SSHPort: 22, User: "root", Fingerprint: "SHA256:fixture"}.record()
	password := token(18)
	var err error
	s.secret, err = n.encryptPassword(s, password)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.saveServer(s, "", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(n.serverFile(s.ID))
	if err != nil || bytes.Contains(raw, []byte(password)) {
		t.Fatal("plaintext password in the registry")
	}
	restored := newNode(n.c)
	restored.dir = n.dir
	if err := restored.loadServers(); err != nil {
		t.Fatal(err)
	}
	s, err = restored.server(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restored.savedPassword(s); err != nil || got != password {
		t.Fatal("cannot read the saved credential after restart")
	}
	rows := restored.catalog("other-session")
	view, err := json.Marshal(rows)
	if err != nil || !rows[0].Saved || !rows[0].Ready || bytes.Contains(view, []byte("sshSecret")) || bytes.Contains(view, []byte(password)) {
		t.Fatal("server view must only advertise credential availability")
	}
	changed := s
	changed.Fingerprint = "SHA256:another"
	if _, err := restored.savedPassword(changed); !errors.Is(err, needLogin) {
		t.Fatal("reused a password for another host key")
	}
	if err := restored.forgetSSH(s.ID); err != nil {
		t.Fatal(err)
	}
	if restored.catalog("")[0].Saved {
		t.Fatal("forgotten credential is still advertised")
	}
	if err := os.Remove(filepath.Join(n.dir, "ssh-credentials.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.savedPassword(s); !errors.Is(err, needLogin) {
		t.Fatal("missing credential key should require login")
	}
}
