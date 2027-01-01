package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPacketBenchmark(t *testing.T) {
	if os.Getenv("ERFAN_NETNS_TEST") != "yes" {
		t.Skip("requires scripts/smoke.sh")
	}
	for _, kind := range []string{ipip, nestedIP, sit, gre, gre6} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			t.Cleanup(cancel)
			l := link{Kind: kind, Source: "192.0.2.2", Host: "192.0.2.1"}
			guard, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(l.Source)})
			if err != nil {
				t.Fatal(err)
			}
			defer guard.Close()
			l.Port = guard.LocalAddr().(*net.UDPAddr).Port
			nonce := random(32)
			p, err := openPacketProbe(l, nonce)
			if err != nil {
				t.Fatal(err)
			}
			defer p.close()

			req := benchmarkRequest{Kind: kind, Source: l.Host, Host: l.Source, Port: l.Port, Token: nonce}
			launchBenchmarkPeer(t, ctx, req)
			var row resultRow
			if err := p.measure(ctx, &row); err != nil || row.Success != sampleCount || row.Mbps <= 0 {
				t.Fatalf("packet benchmark: %+v, %v", row, err)
			}
		})
	}
}

func launchBenchmarkPeer(t *testing.T, ctx context.Context, req benchmarkRequest) (*json.Encoder, benchmarkReady) {
	t.Helper()
	peer := exec.CommandContext(ctx, "ip", "netns", "exec", "et-abroad", "./dist/erfan-tunnel-linux-amd64", "benchmark-peer")
	in, err := peer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := peer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	peer.Stderr = os.Stderr
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.Close()
		if err := peer.Wait(); err != nil {
			t.Error(err)
		}
	})
	input := json.NewEncoder(in)
	if err := input.Encode(req); err != nil {
		t.Fatal(err)
	}
	var ready benchmarkReady
	if err := json.NewDecoder(out).Decode(&ready); err != nil || ready.Error != "" {
		t.Fatalf("peer setup: %v %s", err, ready.Error)
	}
	return input, ready
}

func TestReverseWireBenchmark(t *testing.T) {
	if os.Getenv("ERFAN_NETNS_TEST") != "yes" {
		t.Skip("requires scripts/smoke.sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), benchmarkMethodTimeout)
	t.Cleanup(cancel)
	const local, remote = "192.0.2.2", "192.0.2.1"
	nonce := random(32)
	id := hex.EncodeToString(random(6))
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	temporaryPeer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	e := benchmarkEndpoint{role: "iran"}
	t.Cleanup(e.close)
	req := benchmarkRequest{Kind: reverseWG, Host: remote, ID: id, Slot: 43, PeerKey: temporaryPeer.PublicKey().String()}
	if err = e.setupWG(req, key); err != nil {
		t.Fatal(err)
	}
	req.Host, req.Source, req.Port, req.PeerKey, req.Token = local, remote, e.port, key.PublicKey().String(), nonce
	input, ready := launchBenchmarkPeer(t, ctx, req)
	if err = updateWirePeer(*e.wire, ready.PeerKey); err != nil {
		t.Fatal(err)
	}
	if err = input.Encode(true); err != nil {
		t.Fatal(err)
	}
	var row resultRow
	if err = e.measureWire(ctx, ready.Port, nonce, &row); err != nil || row.Success != sampleCount || row.Mbps <= 0 {
		t.Fatalf("reverse WireGuard benchmark: %+v, %v", row, err)
	}
}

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

func checkBatchOverWireGuard(t *testing.T) {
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
	for _, port := range strings.Split(examplePorts, ",") {
		checkRelays(t, "127.0.0.1", port)
	}
	t.Log("All 14 TCP and UDP ports passed across WireGuard")
}

func saveBatchFromPanel(t *testing.T, n *node, id, ports string) {
	t.Helper()
	secret := token(18)
	n.c.User = "admin"
	n.c.Salt = random(16)
	n.c.Hash = passwordHash(secret, n.c.Salt)
	handler := newHandler(n)
	cookie := ""
	post := func(action string, body map[string]string) *httptest.ResponseRecorder {
		data, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "https://example.test/api/"+action, strings.NewReader(string(data)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Erfan", "1")
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != 200 {
			t.Fatalf("panel %s failed: %s", action, res.Body.String())
		}
		return res
	}
	login := post("login", map[string]string{"user": "admin", "password": secret})
	cookie = strings.Split(login.Header().Get("Set-Cookie"), ";")[0]
	post("ports", map[string]string{"id": id, "ports": ports, "protocol": "both"})
	if n.links[id].Ports != ports {
		t.Fatal("incorrect list")
	}
}

// Run only in the isolated CI namespace. The other end runs the installed unit.
func TestKernelPair(t *testing.T) {
	if os.Getenv("ERFAN_NETNS_TEST") != "yes" {
		t.Skip("requires scripts/smoke.sh")
	}
	for _, kind := range []string{directWG, reverseWG} {
		for _, outer := range []string{"192.0.2.1", "2001:db8::1"} {
			t.Run(kind+"/"+outer, func(t *testing.T) {
				priv, err := wgtypes.GeneratePrivateKey()
				if err != nil {
					t.Fatal(err)
				}
				l := link{ID: "000000000123", Kind: kind, Host: "192.0.2.2", Port: 51820, Slot: 42, MTU: 1380, PeerKey: priv.PublicKey().String()}
				if strings.Contains(outer, ":") {
					l.Host = "2001:db8::2"
				}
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
				dir := t.TempDir()
				iran := newNode(config{Role: "iran", Port: 14563})
				iran.dir = dir
				if err = iran.add(s); err != nil {
					t.Fatal(err)
				}
				defer func() { iran.stopLinks() }()
				saveBatchFromPanel(t, iran, l.ID, examplePorts)
				check := func() {
					t.Helper()
					// The initiator can start before its peer binds the UDP port.
					deadline := time.Now().Add(14 * time.Second)
					for {
						st := status{link: l}
						stats(&st)
						if st.Handshake > 0 {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("handshake timeout", st.Issue)
						}
						time.Sleep(200 * time.Millisecond)
					}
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
					checkBatchOverWireGuard(t)
				}
				check()
				iran.stopLinks()
				if err := exec.Command("systemctl", "restart", unit).Run(); err != nil {
					t.Fatal(err)
				}
				if _, err = control([]byte("{}")); err != nil {
					t.Fatal(err)
				}
				iran = newNode(config{Role: "iran", Port: 14563})
				iran.dir = dir
				if err := iran.restore(); err != nil {
					t.Fatal(err)
				}
				if len(iran.forwards[l.ID]) != 28 {
					t.Fatalf("did not restore all ports: %v", iran.forwardIssues)
				}
				time.Sleep(300 * time.Millisecond)
				check()
				saveBatchFromPanel(t, iran, l.ID, "")
				if len(iran.forwards[l.ID]) != 0 {
					t.Fatal("forwarding still enabled")
				}
				if err := iran.remove(l.ID); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestLocalPair(t *testing.T) {
	if os.Getenv("ERFAN_NETNS_TEST") != "yes" {
		t.Skip("requires scripts/smoke.sh")
	}
	n := newNode(config{Role: "iran", IP: "192.0.2.2", Port: 14563})
	n.dir = t.TempDir()
	defer n.stopLinks()
	for i, kind := range []string{ipip, nestedIP, sit, gre, gre6} {
		l := link{ID: fmt.Sprintf("%012x", i+1), Host: "192.0.2.1", Kind: kind, Slot: i + 100}
		l.MTU = l.maxMTU()
		l.Source = n.c.IP
		if kind == ipip {
			l.Slot = n.underlay(l).Slot
		}
		remote := l
		remote.Host = l.Source
		remote.Source = l.Host
		data, _ := json.Marshal(request{Action: "add", Link: remote})
		if _, err := control(data); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		defer func() {
			data, _ := json.Marshal(request{Action: "remove", Link: link{ID: l.ID}})
			if _, err := control(data); err != nil {
				t.Error(err)
			}
		}()
		if err := n.add(storedLink{link: l}); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		a, b := l.ips("iran")
		t.Log(kind, a, b)
		if _, err := measure(a, b); err != nil {
			for _, args := range [][]string{{"-d", "-s", "link", "show", "dev", n.device(l)}, {"route", "get", b}, {"netns", "exec", "et-abroad", "ip", "-d", "-s", "link", "show", "dev", n.device(l)}, {"netns", "exec", "et-abroad", "ip", "route", "get", a}} {
				data, _ := exec.Command("ip", args...).CombinedOutput()
				t.Log(string(data))
			}
			t.Fatalf("%s: %v", kind, err)
		}
		if err := n.setLocalEnabled(l.ID, false); err != nil {
			t.Fatal(err)
		}
		if err := n.setLocalEnabled(l.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.setLocalEnabled("000000000001", false); err != nil {
		t.Fatal(err)
	}
	if _, err := measure(n.links["000000000002"].ips("iran")); err != nil {
		t.Fatal("shared IPIP must survive IPv4 disable", err)
	}
}
