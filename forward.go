package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type forwardSpec struct {
	Ports    string `json:"ports,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

type socketKey struct {
	network string
	port    string
}

// Canonicalize once at the boundary. A blank list explicitly disables forwarding.
func (spec *forwardSpec) parse(panelPort int) ([]socketKey, error) {
	if strings.TrimSpace(spec.Ports) == "" {
		*spec = forwardSpec{}
		return nil, nil
	}
	if spec.Protocol == "" {
		spec.Protocol = "tcp"
	}
	if spec.Protocol != "tcp" && spec.Protocol != "udp" && spec.Protocol != "both" {
		return nil, errors.New("پروتکل باید TCP، UDP یا هر دو باشد.")
	}
	raw := strings.Map(func(r rune) rune {
		switch {
		case r >= '۰' && r <= '۹':
			return r - '۰' + '0'
		case r >= '٠' && r <= '٩':
			return r - '٠' + '0'
		case r == '،':
			return ','
		}
		return r
	}, spec.Ports)
	seen := map[int]bool{}
	var ports []string
	var sockets []socketKey
	for i, part := range strings.Split(raw, ",") {
		v := strings.TrimSpace(part)
		p, err := strconv.ParseUint(v, 10, 16)
		if err != nil || p == 0 || len(v) > 5 {
			return nil, fmt.Errorf("پورت شمارهٔ %d در فهرست معتبر نیست. عددی بین ۱ و ۶۵۵۳۵ وارد کنید.", i+1)
		}
		num := int(p)
		port := strconv.Itoa(num)
		if num == panelPort || num == 22 || port == probePort {
			return nil, fmt.Errorf("پورت %d برای مدیریت یا تست کیفیت رزرو شده است.", num)
		}
		if seen[num] {
			continue
		}
		seen[num] = true
		if len(seen) > 128 {
			return nil, errors.New("در هر تونل حداکثر ۱۲۸ پورت وارد کنید.")
		}
		ports = append(ports, port)
		for _, proto := range []string{"tcp", "udp"} {
			if spec.Protocol == "both" || spec.Protocol == proto {
				sockets = append(sockets, socketKey{proto, port})
			}
		}
	}
	spec.Ports = strings.Join(ports, ",")
	return sockets, nil
}

type forwardingPath struct {
	listen, local, remote, device string
	usage                         *usageBook
	https                         *panelHTTPS
	dialTCP                       func(context.Context, string) (net.Conn, error)
}
type forwarder struct {
	meter   meter
	https   *panelHTTPS
	tcp     *net.TCPListener
	udp     *net.UDPConn
	dest    string
	dialer  net.Dialer
	dialTCP func(context.Context, string) (net.Conn, error)
	ctx     context.Context
	cancel  context.CancelFunc
}
type forwards map[socketKey]*forwarder

func (f *forwarder) close() {
	f.cancel()
	if f.tcp != nil {
		f.tcp.Close()
	}
	if f.udp != nil {
		f.udp.Close()
	}
}
func (group forwards) close() {
	for _, f := range group {
		f.close()
	}
}

// Bind the complete delta before persisting or starting any new relay.
// Reuse unchanged sockets so existing connections survive edits.
func (old forwards) replace(path forwardingPath, keys []socketKey, save func() error) (forwards, error) {
	next := forwards{}
	staged := forwards{}
	for _, key := range keys {
		if f := old[key]; f != nil {
			next[key] = f
			continue
		}
		f, err := path.bind(key)
		if err != nil {
			staged.close()
			return old, fmt.Errorf("پورت %s/%s روی سرور ایران در دسترس نیست (%w). فهرست تغییر نکرد.", key.port, strings.ToUpper(key.network), err)
		}
		staged[key] = f
		next[key] = f
	}
	if err := save(); err != nil {
		staged.close()
		return old, err
	}
	for k, f := range old {
		if next[k] == nil {
			f.close()
		}
	}
	for _, f := range staged {
		if f.tcp != nil {
			go f.serveTCP()
		} else {
			go f.serveUDP()
		}
	}
	return next, nil
}

func (path forwardingPath) bind(key socketKey) (*forwarder, error) {
	addr := net.JoinHostPort(path.listen, key.port)
	f := &forwarder{dest: net.JoinHostPort(path.remote, key.port)}
	f.meter.port, _ = strconv.Atoi(key.port)
	f.meter.book = path.usage
	f.dialer.Timeout = 10 * time.Second
	if path.device != "" {
		bindDevice(&f.dialer, path.device)
	}
	if key.network == "tcp" {
		if key.port == "80" {
			f.https = path.https
		}
		network := "tcp"
		if net.ParseIP(path.listen).To4() != nil {
			network = "tcp4"
		}
		ln, err := net.Listen(network, addr)
		if err != nil {
			return nil, err
		}
		f.tcp = ln.(*net.TCPListener)
		f.dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(path.local)}
		f.dialTCP = path.dialTCP
		if f.dialTCP == nil {
			f.dialTCP = func(ctx context.Context, dest string) (net.Conn, error) {
				return f.dialer.DialContext(ctx, "tcp", dest)
			}
		}
	} else {
		ln, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, err
		}
		f.udp = ln.(*net.UDPConn)
		f.dialer.LocalAddr = &net.UDPAddr{IP: net.ParseIP(path.local)}
	}
	f.ctx, f.cancel = context.WithCancel(context.Background())
	return f, nil
}

// Bound the number of active relays across all links.
var tcpSlots = make(chan struct{}, 4096)
var udpSlots = make(chan struct{}, 2048)

func (f *forwarder) serveTCP() {
	for {
		client, err := f.tcp.AcceptTCP()
		if err != nil {
			if f.ctx.Err() != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case tcpSlots <- struct{}{}:
			go f.relayTCP(client)
		default:
			client.Close()
		}
	}
}
func (f *forwarder) relayTCP(client *net.TCPConn) {
	defer func() { client.Close(); <-tcpSlots }()
	var stream net.Conn = client
	if f.https != nil {
		stream = f.https.routeHTTP01(client)
		if stream == nil {
			return
		}
	}
	peer, err := f.dialTCP(f.ctx, f.dest)
	if err != nil {
		return
	}
	defer peer.Close()
	stop := context.AfterFunc(f.ctx, func() { client.Close(); peer.Close() })
	defer stop()
	relayMetered(stream, peer, f.meter)
}

func relayStream(client, peer net.Conn) {
	relayMetered(client, peer, meter{})
}

func relayMetered(client, peer net.Conn, usage meter) {
	pipe := func(dst, src net.Conn, upload bool) {
		var sink io.Writer = dst
		if usage.book != nil {
			sink = measuredWriter{meter: usage, upload: upload, dst: dst}
		}
		if _, err := io.Copy(sink, src); err != nil {
			dst.Close()
			src.Close()
			return
		}
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		} else {
			dst.Close()
		}
	}
	done := make(chan struct{})
	go func() { pipe(peer, client, true); close(done) }()
	pipe(client, peer, false)
	<-done
}

const udpIdle = time.Minute

// A distinct connected socket per client ensures replies go to the right sender.
func (f *forwarder) serveUDP() {
	var mu sync.Mutex
	clients := make(map[netip.AddrPort]net.Conn)
	buf := make([]byte, 65535)
	for {
		n, addr, err := f.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if f.ctx.Err() != nil {
				return
			}
			continue
		}
		mu.Lock()
		peer := clients[addr]
		mu.Unlock()
		if peer == nil {
			select {
			case udpSlots <- struct{}{}:
			default:
				continue
			}
			peer, err = f.dialer.DialContext(f.ctx, "udp", f.dest)
			if err != nil {
				<-udpSlots
				continue
			}
			mu.Lock()
			clients[addr] = peer
			mu.Unlock()
			go func() {
				defer func() {
					mu.Lock()
					delete(clients, addr)
					mu.Unlock()
					peer.Close()
					<-udpSlots
				}()
				stop := context.AfterFunc(f.ctx, func() { peer.Close() })
				defer stop()
				reply := make([]byte, 65535)
				for {
					peer.SetReadDeadline(time.Now().Add(udpIdle))
					size, e := peer.Read(reply)
					if e != nil {
						return
					}
					if _, e = f.meter.write(reply[:size], false, true, func(data []byte) (int, error) { return f.udp.WriteToUDPAddrPort(data, addr) }); e != nil {
						return
					}
				}
			}()
		}
		peer.SetReadDeadline(time.Now().Add(udpIdle))
		if _, err = f.meter.write(buf[:n], true, true, peer.Write); err != nil {
			peer.Close()
		}
	}
}
