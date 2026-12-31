package main

import (
	"net"
	"path/filepath"
	"testing"
)

func TestSSHForwardKeepsWorkingPortsWhenAnEditCannotBind(t *testing.T) {
	reserve := func() net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	portOf := func(l net.Listener) string {
		_, port, err := net.SplitHostPort(l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return port
	}
	blocked := reserve()
	free := reserve()
	first := portOf(free)
	free.Close()

	tunnel := &sshForward{file: filepath.Join(t.TempDir(), "ssh-forward.json"), remote: "[::1]:0"}
	defer tunnel.stop()
	if err := tunnel.editPorts(forwardSpec{Ports: first + "," + portOf(blocked)}, 14563); err != nil {
		t.Fatalf("save while disabled: %v", err)
	}
	if err := tunnel.setEnabled(true, 14563); err == nil || tunnel.view().Enabled || len(tunnel.ports) != 0 {
		t.Fatal("an occupied port must leave the whole tunnel disabled")
	}
	if err := tunnel.editPorts(forwardSpec{Ports: first}, 14563); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.setEnabled(true, 14563); err != nil {
		t.Fatal(err)
	}
	key := socketKey{"tcp", first}
	original := tunnel.ports[key]
	if original == nil {
		t.Fatal("first forwarding listener was not installed")
	}
	if err := tunnel.editPorts(forwardSpec{Ports: first + "," + portOf(blocked)}, 14563); err == nil {
		t.Fatal("adding an occupied port should fail")
	}
	if tunnel.ports[key] != original || tunnel.view().Ports != first {
		t.Fatal("failed edit replaced the active forwarding listener")
	}
	if err := tunnel.editPorts(forwardSpec{Ports: first, Protocol: "udp"}, 14563); err == nil {
		t.Fatal("SSH must reject UDP")
	}
	if err := tunnel.setEnabled(false, 14563); err != nil {
		t.Fatal(err)
	}
	var saved sshForwardConfig
	if err := readJSON(tunnel.file, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Enabled || saved.Ports != first || len(tunnel.ports) != 0 {
		t.Fatal("turning off must release listeners and keep the saved port list")
	}
}
