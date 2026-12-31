package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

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
