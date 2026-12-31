package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPrivateEcho(t *testing.T) {
	if os.Getenv("ERFAN_ECHO_TEST") != "yes" {
		t.Skip("CI private network only")
	}
	_, host := (link{Slot: 42}).ips("iran")
	for _, port := range strings.Split(examplePorts, ",") {
		startEcho(t, host, port)
	}
	fmt.Println("ready")
	io.Copy(io.Discard, os.Stdin)
}

func checkBatchOverWireGuard(t *testing.T, s storedLink) {
	t.Helper()
	// Spawn the destination services in the opposite namespace on the tunnel IP only.
	cmd := exec.Command("ip", "netns", "exec", "et-abroad", os.Args[0], "-test.run=^TestPrivateEcho$")
	cmd.Env = append(os.Environ(), "ERFAN_ECHO_TEST=yes")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		io.Copy(io.Discard, out)
		if e := cmd.Wait(); e != nil {
			t.Error(e)
		}
	}()
	reader := bufio.NewScanner(out)
	if !reader.Scan() || reader.Text() != "ready" {
		t.Log(reader.Text())
		for reader.Scan() {
			t.Log(reader.Text())
		}
		t.Fatal("echo services failed to start")
	}
	n := newNode(config{Role: "iran", Port: 14563})
	s.forwardSpec = forwardSpec{Ports: examplePorts, Protocol: "both"}
	if err = n.applyForwards(s, false); err != nil {
		t.Fatal(err)
	}
	defer n.forwards[s.ID].close()
	for _, port := range strings.Split(examplePorts, ",") {
		checkRelays(t, "127.0.0.1", port)
	}
	t.Log("All 14 TCP and UDP ports passed across WireGuard")
}

// Run only in the isolated CI namespace. The other end runs the installed unit.
func TestKernelPair(t *testing.T) {
	if os.Getenv("ERFAN_NETNS_TEST") != "yes" {
		t.Skip("requires scripts/smoke.sh")
	}
	for _, outer := range []string{"192.0.2.1", "2001:db8::1"} {
		t.Run(outer, func(t *testing.T) {
			priv, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			l := link{ID: "000000000123", Host: "192.0.2.2", Port: 51820, Slot: 42, MTU: 1380, PeerKey: priv.PublicKey().String()}
			data, _ := json.Marshal(request{Action: "add", Link: l})
			key, err := control(data)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				b, _ := json.Marshal(request{Action: "remove", Link: link{ID: l.ID}})
				if _, err := control(b); err != nil {
					t.Error(err)
				}
			}()
			l.Host = outer
			l.PeerKey = key
			s := storedLink{l, priv.String()}
			if err = up(s, "iran"); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := down(s); err != nil {
					t.Error(err)
				}
			}()
			check := func() {
				t.Helper()
				m, e := measure(l.ips("iran"))
				if e != nil || m.Mbps <= 0 || m.Lost > 1 {
					t.Fatal(m, e)
				}
				st := status{link: l}
				stats(&st)
				if st.Handshake == 0 || st.Received == 0 || st.Sent == 0 {
					t.Fatal(st)
				}
				t.Log("WireGuard handshake, UDP echo and TCP transfer passed")
				checkBatchOverWireGuard(t, s)
			}
			check()
			if err := exec.Command("systemctl", "restart", unit).Run(); err != nil {
				t.Fatal(err)
			}
			if _, err = control([]byte("{}")); err != nil {
				t.Fatal(err)
			}
			if err := up(s, "iran"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond)
			check()
		})
	}
}
