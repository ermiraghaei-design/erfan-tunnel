package main

import (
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
		keep := 25 * time.Second
		p.PersistentKeepaliveInterval = &keep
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
