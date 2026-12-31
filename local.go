package main

import (
	"crypto/sha256"
	wirebinary "encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const (
	ipip     = "ipip"
	sit      = "sit"
	nestedIP = "ipip-sit"
	gre      = "gre"
	gre6     = "gre6"
)

func publicIPv4(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is4() && validIP(host) && !ip.IsPrivate()
}

func (l link) isLocal() bool {
	switch l.Kind {
	case ipip, sit, nestedIP, gre, gre6:
		return true
	}
	return false
}

func (l link) isV6() bool { return l.Kind == sit || l.Kind == nestedIP || l.Kind == gre6 }

func (l link) maxMTU() int {
	switch l.Kind {
	case nestedIP:
		return 1460
	case gre, gre6:
		return 1472
	default:
		return 1480
	}
}

// Linux permits one unkeyed IPIP device per pair. Both the IPv4 tunnel and
// its nested SIT tunnel use the same underlying interface and /30.
func (n *node) underlay(l link) link {
	hosts := []string{canonicalHost(l.Source), canonicalHost(l.Host)}
	sort.Strings(hosts)
	digest := sha256.Sum256([]byte(strings.Join(hosts, "/")))
	return link{Kind: ipip, Host: l.Host, Source: l.Source, ID: fmt.Sprintf("%x", digest[:6]),
		Slot: int(wirebinary.BigEndian.Uint16(digest[6:8])) % 16384, MTU: 1480}
}

func (n *node) device(l link) string {
	if l.Kind == ipip {
		return "eb" + n.underlay(l).ID
	}
	return l.dev()
}

func (n *node) usesBase(l link) bool {
	for id, other := range n.links {
		if id != l.ID && n.probes[id] != nil && (other.Kind == ipip || other.Kind == nestedIP) &&
			other.Host == l.Host {
			return true
		}
	}
	return false
}

func (n *node) upLink(s storedLink) error {
	if !s.isLocal() {
		return up(s, n.c.Role)
	}
	if !publicIPv4(s.Source) || s.Source == s.Host || n.c.IP != "" && n.c.IP != s.Source {
		return fmt.Errorf("این نوع تونل به دو IPv4 عمومی متفاوت نیاز دارد")
	}
	if s.Kind == ipip && s.Slot != n.underlay(s.link).Slot {
		return fmt.Errorf("شناسهٔ شبکهٔ خصوصی با دو سرور مطابقت ندارد")
	}
	base := n.underlay(s.link)
	if s.Kind == ipip || s.Kind == nestedIP {
		if !n.usesBase(s.link) {
			if err := n.upLocal(base, s.Source, s.Host, ""); err != nil {
				return err
			}
		}
		if s.Kind == ipip {
			return nil
		}
		a, b := base.ips(n.c.Role)
		if err := n.upLocal(s.link, a, b, n.device(base)); err != nil {
			if !n.usesBase(s.link) {
				n.downLocal(base)
			}
			return err
		}
		return nil
	}
	return n.upLocal(s.link, s.Source, s.Host, "")
}

func (n *node) downLink(s storedLink) error {
	if !s.isLocal() {
		return down(s)
	}
	if s.Kind != ipip {
		if err := n.downLocal(s.link); err != nil {
			return err
		}
	}
	if (s.Kind == ipip || s.Kind == nestedIP) && !n.usesBase(s.link) {
		return n.downLocal(n.underlay(s.link))
	}
	return nil
}

func (n *node) deactivate(s storedLink) error {
	if p := n.probes[s.ID]; p != nil {
		if err := n.downLink(s); err != nil {
			return err
		}
		p.close()
		delete(n.probes, s.ID)
	}
	n.forwards[s.ID].close()
	delete(n.forwards, s.ID)
	return nil
}

func (n *node) setLocalEnabled(id string, enabled bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, ok := n.links[id]
	if !ok || !s.isLocal() || n.c.Role != "iran" {
		return fmt.Errorf("تونل محلی پیدا نشد")
	}
	if enabled {
		s.Disabled = false
		start := n.probes[id] == nil
		if start {
			if err := n.activate(s); err != nil {
				return err
			}
		}
		if err := n.applyForwards(s, true); err != nil {
			if start {
				n.deactivate(s)
			}
			return err
		}
	} else {
		s.Disabled = true
		if err := writeJSON(n.file(id), s); err != nil {
			return err
		}
		if err := n.deactivate(s); err != nil {
			return err
		}
		n.links[id] = s
	}
	delete(n.issues, id)
	delete(n.forwardIssues, id)
	return nil
}
