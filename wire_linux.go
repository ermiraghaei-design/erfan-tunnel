package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Never fall back to an ordinary route if this tunnel goes away.
func bindDevice(d *net.Dialer, device string) {
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var inner error
		if err := c.Control(func(fd uintptr) {
			inner = unix.BindToDevice(int(fd), device)
		}); err != nil {
			return err
		}
		return inner
	}
}

func (n *node) upLocal(l link, src, dst, parent string) error {
	name := n.device(l)
	alias := "erfan-tunnel:" + l.ID
	attrs := netlink.LinkAttrs{Name: name, MTU: l.MTU, Alias: alias}
	local, remote := net.ParseIP(src).To4(), net.ParseIP(dst).To4()
	var index uint32
	if parent != "" {
		base, err := netlink.LinkByName(parent)
		if err != nil {
			return err
		}
		index = uint32(base.Attrs().Index)
	} else {
		routes, err := netlink.RouteGet(remote)
		if err != nil || len(routes) == 0 || routes[0].LinkIndex == 0 || routes[0].Type == unix.RTN_LOCAL {
			return errors.New("مسیر خروجی IPv4 سرور مقابل مشخص نیست")
		}
		index = uint32(routes[0].LinkIndex)
	}
	var dev netlink.Link
	switch l.Kind {
	case ipip:
		dev = &netlink.Iptun{LinkAttrs: attrs, Link: index, Local: local, Remote: remote, Ttl: 64, PMtuDisc: 1, Proto: unix.IPPROTO_IPIP}
	case sit, nestedIP:
		dev = &netlink.Sittun{LinkAttrs: attrs, Link: index, Local: local, Remote: remote, Ttl: 64, PMtuDisc: 1, Proto: unix.IPPROTO_IPV6}
	case gre, gre6:
		g := &netlink.Gretun{LinkAttrs: attrs, Link: index, Local: local, Remote: remote, Ttl: 64, PMtuDisc: 1}
		if l.Kind == gre6 {
			g.IKey, g.OKey = uint32(l.Slot+1), uint32(l.Slot+1)
		}
		dev = g
	default:
		return errors.New("unknown IP tunnel")
	}
	if err := n.downLocal(l); err != nil {
		return err
	}
	a, _ := l.ips(n.c.Role)
	suffix, family := "/30", netlink.FAMILY_V4
	if l.isV6() {
		suffix, family = "/126", netlink.FAMILY_V6
	}
	address, err := netlink.ParseAddr(a + suffix)
	if err != nil {
		return err
	}
	routes, err := netlink.RouteList(nil, family)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.Dst != nil {
			bits, _ := r.Dst.Mask.Size()
			if bits > 0 && (r.Dst.Contains(address.IP) || address.IPNet.Contains(r.Dst.IP)) {
				return errors.New("مسیر خصوصی با مسیر دیگری روی سرور تداخل دارد")
			}
		}
	}
	if err := netlink.LinkAdd(dev); err != nil {
		return err
	}
	ready := false
	defer func() {
		if !ready {
			netlink.LinkDel(dev)
		}
	}()
	if err := netlink.LinkSetAlias(dev, alias); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(dev); err != nil {
		return err
	}
	if l.isV6() {
		address.Flags = unix.IFA_F_NODAD
	}
	if err := netlink.AddrAdd(dev, address); err != nil {
		return err
	}
	ready = true
	return nil
}

func (n *node) downLocal(l link) error {
	dev, err := netlink.LinkByName(n.device(l))
	if err != nil {
		var missing netlink.LinkNotFoundError
		if errors.As(err, &missing) {
			return nil
		}
		return err
	}
	if dev.Attrs().Alias != "erfan-tunnel:"+l.ID {
		return errors.New("refusing to alter an unmanaged interface")
	}
	return netlink.LinkDel(dev)
}

func localStats(st *status, name string) {
	dev, err := netlink.LinkByName(name)
	if err != nil || dev.Attrs().Statistics == nil {
		st.Issue = "رابط محلی در دسترس نیست"
		st.Connected = false
		return
	}
	st.Received = int64(dev.Attrs().Statistics.RxBytes)
	st.Sent = int64(dev.Attrs().Statistics.TxBytes)
}

// Count each default-route interface once, excluding tunnel and bridge totals.
func serverTraffic() *traffic {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil
	}
	seen := map[int]bool{}
	var total traffic
	for _, r := range routes {
		if r.Dst != nil {
			bits, _ := r.Dst.Mask.Size()
			if bits != 0 {
				continue
			}
		}
		if r.LinkIndex <= 0 || seen[r.LinkIndex] {
			continue
		}
		dev, err := netlink.LinkByIndex(r.LinkIndex)
		if err != nil || dev.Attrs().Statistics == nil {
			continue
		}
		seen[r.LinkIndex] = true
		total.Upload += int64(dev.Attrs().Statistics.TxBytes)
		total.Download += int64(dev.Attrs().Statistics.RxBytes)
	}
	if len(seen) == 0 {
		return nil
	}
	return &total
}

func down(l storedLink) error {
	iface, err := netlink.LinkByName(l.dev())
	if err != nil {
		var missing netlink.LinkNotFoundError
		if errors.As(err, &missing) {
			return nil
		}
		return err
	}
	// Match the key that was persisted for this interface. Some kernels omit
	// the alias on link creation, so the display label alone is unreliable.
	key, err := wgtypes.ParseKey(l.PrivateKey)
	if err != nil || iface.Type() != "wireguard" {
		return errors.New("refusing to alter an unmanaged interface")
	}
	wc, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wc.Close()
	d, err := wc.Device(l.dev())
	if err != nil {
		return err
	}
	if d.PublicKey != key.PublicKey() {
		return errors.New("refusing to alter an unmanaged interface")
	}
	return netlink.LinkDel(iface)
}
func up(s storedLink, role string) error {
	return upWire(s, role, 25*time.Second)
}

func upWire(s storedLink, role string, keepalive time.Duration) error {
	priv, err := wgtypes.ParseKey(s.PrivateKey)
	if err != nil {
		return err
	}
	peer, err := wgtypes.ParseKey(s.PeerKey)
	if err != nil {
		return err
	}
	local, remote := s.ips(role)
	address, err := netlink.ParseAddr(local + "/30")
	if err != nil {
		return err
	}
	if err = down(s); err != nil {
		return err
	}
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.Dst == nil {
			continue
		}
		bits, _ := r.Dst.Mask.Size()
		if bits > 0 && (r.Dst.Contains(address.IP) || address.IPNet.Contains(r.Dst.IP)) {
			return errors.New("10.203.x.x subnet conflicts with existing route")
		}
	}
	dev := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: s.dev(), MTU: s.MTU, Alias: "erfan-tunnel:" + s.ID}}
	if err = netlink.LinkAdd(dev); err != nil {
		return fmt.Errorf("create WireGuard interface: %w", err)
	}
	ready := false
	defer func() {
		if !ready {
			netlink.LinkDel(dev)
		}
	}()
	if err = netlink.AddrAdd(dev, address); err != nil {
		return err
	}
	wc, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wc.Close()
	_, allowed, _ := net.ParseCIDR(remote + "/32")
	p := wgtypes.PeerConfig{PublicKey: peer, ReplaceAllowedIPs: true, AllowedIPs: []net.IPNet{*allowed}}
	cfg := wgtypes.Config{PrivateKey: &priv, ReplacePeers: true}
	if s.initiates(role) {
		p.PersistentKeepaliveInterval = &keepalive
		p.Endpoint = &net.UDPAddr{IP: net.ParseIP(s.Host), Port: s.Port}
	} else {
		cfg.ListenPort = &s.Port
	}
	cfg.Peers = []wgtypes.PeerConfig{p}
	if err = wc.ConfigureDevice(s.dev(), cfg); err != nil {
		return err
	}
	if err = netlink.LinkSetUp(dev); err != nil {
		return err
	}
	ready = true
	return nil
}
func stats(st *status) {
	wc, err := wgctrl.New()
	if err != nil {
		st.Issue = err.Error()
		return
	}
	defer wc.Close()
	d, err := wc.Device(st.dev())
	if err != nil || len(d.Peers) != 1 {
		st.Issue = "رابط WireGuard در دسترس نیست"
		return
	}
	p := d.Peers[0]
	if !p.LastHandshakeTime.IsZero() {
		st.Handshake = p.LastHandshakeTime.Unix()
	}
	st.Sent = p.TransmitBytes
	st.Received = p.ReceiveBytes
}
func wirePort(id string) (int, error) {
	wc, err := wgctrl.New()
	if err != nil {
		return 0, err
	}
	defer wc.Close()
	d, err := wc.Device(id)
	if err != nil {
		return 0, err
	}
	return d.ListenPort, nil
}
func updateWirePeer(s storedLink, key string) error {
	wc, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wc.Close()
	pub, err := wgtypes.ParseKey(key)
	if err != nil {
		return err
	}
	_, remote := s.ips("iran")
	_, ip, _ := net.ParseCIDR(remote + "/32")
	return wc.ConfigureDevice(s.dev(), wgtypes.Config{ReplacePeers: true, Peers: []wgtypes.PeerConfig{{PublicKey: pub, AllowedIPs: []net.IPNet{*ip}}}})
}

func startWireHandshake(s storedLink) error {
	wc, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wc.Close()
	pub, err := wgtypes.ParseKey(s.PeerKey)
	if err != nil {
		return err
	}
	keep := 2 * time.Second
	peer := wgtypes.PeerConfig{PublicKey: pub, UpdateOnly: true, PersistentKeepaliveInterval: &keep}
	return wc.ConfigureDevice(s.dev(), wgtypes.Config{Peers: []wgtypes.PeerConfig{peer}})
}

func awaitWireHandshake(ctx context.Context, id string) error {
	wc, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wc.Close()
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	for {
		d, err := wc.Device(id)
		if err != nil {
			return err
		}
		if len(d.Peers) == 1 && !d.Peers[0].LastHandshakeTime.IsZero() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
