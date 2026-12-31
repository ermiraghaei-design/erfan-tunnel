package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

const examplePorts = "85,80,8080,2095,8880,2052,8443,443,2086,2087,2053,2020,2082,2054"

func TestPortList(t *testing.T) {
	for _, tt := range []struct {
		list, proto, want string
		count             int
	}{
		{examplePorts, "both", examplePorts, 28},
		{" ۸۰ ، 80, ٤٤٣ , ۰۰۸۵ ", "", "80,443,85", 3},
		{"1,65535", "udp", "1,65535", 2},
		{" ", "both", "", 0},
	} {
		s := forwardSpec{tt.list, tt.proto}
		keys, err := s.parse(14563)
		if err != nil || len(keys) != tt.count || s.Ports != tt.want {
			t.Fatal(s, keys, err)
		}
	}
	for _, list := range []string{"80,", "0", "80,,443", "443,65536", "-32", "+1", "22", "14563", "39475", "80:81", "10-20", "80,abc"} {
		s := forwardSpec{Ports: list}
		if _, err := s.parse(14563); err == nil {
			t.Fatalf("accepted %q", list)
		}
	}
	s := forwardSpec{Ports: "80", Protocol: "http"}
	if _, err := s.parse(14563); err == nil {
		t.Fatal("accepted unknown protocol")
	}
	var many []string
	for i := 1000; i < 1129; i++ {
		many = append(many, strconv.Itoa(i))
	}
	s = forwardSpec{Ports: strings.Join(many, ",")}
	if _, err := s.parse(14563); err == nil {
		t.Fatal("missing count limit")
	}
}

// Echo endpoints are test-only and listen on the selected loopback or private IP.
func startEcho(t *testing.T, host, port string) string {
	t.Helper()
	// Windows can reserve a different set of ephemeral ports for each
	// protocol. Keep a candidate only after both sockets are bound.
	var tcp net.Listener
	var udp net.PacketConn
	var err error
	for range 32 {
		udp, err = net.ListenPacket("udp4", net.JoinHostPort(host, port))
		if err != nil {
			t.Fatal(err)
		}
		candidate := strconv.Itoa(udp.LocalAddr().(*net.UDPAddr).Port)
		tcp, err = net.Listen("tcp4", net.JoinHostPort(host, candidate))
		if err == nil {
			port = candidate
			break
		}
		udp.Close()
		if port != "0" {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close(); udp.Close() })
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				b, err := io.ReadAll(io.LimitReader(c, 512))
				if err == nil {
					c.Write(append([]byte(port+"/"), b...))
				}
			}()
		}
	}()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udp.WriteTo(append([]byte(port+"/"), buf[:n]...), addr)
		}
	}()
	return port
}

func checkRelays(t *testing.T, host, port string) {
	t.Helper()
	for _, proto := range []string{"tcp", "udp", "udp"} {
		c, err := net.DialTimeout(proto, net.JoinHostPort(host, port), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		payload := token(12)
		if _, err = c.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
		if tcp, ok := c.(*net.TCPConn); ok {
			if e := tcp.CloseWrite(); e != nil {
				t.Fatal(e)
			}
		}
		expect := port + "/" + payload
		buf := make([]byte, len(expect))
		if _, err = io.ReadFull(c, buf); err != nil || string(buf) != expect {
			t.Fatalf("%s/%s: %q %v", port, proto, buf, err)
		}
	}
}

func TestRelayBatch(t *testing.T) {
	path := forwardingPath{listen: "127.0.0.1", local: "127.0.0.1", remote: "127.0.0.2"}
	port := startEcho(t, path.remote, "0")
	other := startEcho(t, path.remote, "0")
	group := forwards{}
	defer func() { group.close() }()
	apply := func(ports string, save func() error) error {
		spec := forwardSpec{ports, "both"}
		keys, err := spec.parse(14563)
		if err != nil {
			return err
		}
		group, err = group.replace(path, keys, save)
		return err
	}
	ok := func() error { return nil }
	if err := apply(port, ok); err != nil {
		t.Fatal(err)
	}
	checkRelays(t, path.listen, port)
	existing := group[socketKey{"tcp", port}]
	if err := apply(other, func() error { return errors.New("disk full") }); err == nil {
		t.Fatal("write error lost")
	}
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	blocked := busy.Addr().(*net.TCPAddr).Port
	if err := apply(fmt.Sprintf("%s,%d", other, blocked), func() error { t.Fatal("saved partial list"); return nil }); err == nil {
		t.Fatal("expected occupied port")
	}
	checkRelays(t, path.listen, port)
	if err := apply(port+","+other, ok); err != nil {
		t.Fatal(err)
	}
	if group[socketKey{"tcp", port}] != existing {
		t.Fatal("unchanged port was restarted")
	}
	checkRelays(t, path.listen, other)
	if err := apply("", ok); err != nil || len(group) != 0 {
		t.Fatal("did not clear", err)
	}
	if err := apply(port+","+other, ok); err != nil {
		t.Fatal("listeners not released", err)
	}
}
