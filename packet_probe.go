package main

import (
	"bytes"
	"context"
	wirebinary "encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// Private network probes use only fixed synthetic datagrams. The kernel
// supplies the outer address and routes. No device, route, or active tunnel is
// opened or modified. The two helpers only echo their own per-run nonce.
type packetProbe struct {
	conn   *net.IPConn
	remote *net.IPAddr
	secret []byte
	kind   string
	port   int
}

func openPacketProbe(l link, secret []byte) (*packetProbe, error) {
	if !publicIPv4(l.Host) || !publicIPv4(l.Source) || l.Source == l.Host || len(secret) != 32 {
		return nil, errUnsupported
	}
	proto := 4
	switch l.Kind {
	case ipip, nestedIP:
	case sit:
		proto = 41
	case gre, gre6:
		proto = 47
	default:
		return nil, errUnsupported
	}
	conn, err := net.ListenIP(fmt.Sprintf("ip4:%d", proto), &net.IPAddr{IP: net.ParseIP(l.Source)})
	if err != nil {
		return nil, err
	}
	return &packetProbe{conn: conn, remote: &net.IPAddr{IP: net.ParseIP(l.Host)}, kind: l.Kind, secret: secret, port: l.Port}, nil
}
func (p *packetProbe) close() { p.conn.Close() }

func checksum(data []byte) uint16 {
	var value uint32
	for len(data) >= 2 {
		value += uint32(wirebinary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) > 0 {
		value += uint32(data[0]) << 8
	}
	for value > 65535 {
		value = (value & 65535) + (value >> 16)
	}
	return ^uint16(value)
}

// This is an isolated IP-layer benchmark. It uses reserved test endpoints
// and a one-hop inner datagram so a packet cannot be forwarded on another hop.
func probeV4(data []byte, protocol byte, reply bool) []byte {
	head := make([]byte, 20)
	head[0] = 0x45
	wirebinary.BigEndian.PutUint16(head[2:4], uint16(20+len(data)))
	head[8], head[9] = 1, protocol
	head[12], head[13], head[15] = 198, 18, 1
	head[16], head[17], head[19] = 198, 18, 2
	if reply {
		head[15], head[19] = 2, 1
	}
	wirebinary.BigEndian.PutUint16(head[10:12], checksum(head))
	return append(head, data...)
}

func probeV6(data []byte, reply bool) []byte {
	head := make([]byte, 40)
	head[0] = 0x60
	wirebinary.BigEndian.PutUint16(head[4:6], uint16(len(data)))
	head[6], head[7] = 17, 1
	head[8], head[24] = 0xfd, 0xfd
	head[23], head[39] = 1, 2
	if reply {
		head[23], head[39] = 2, 1
	}
	pseudo := append(append([]byte{}, head[8:]...), 0, 0, head[4], head[5], 0, 0, 0, 17)
	sum := checksum(append(pseudo, data...))
	if sum == 0 {
		sum = 65535
	}
	wirebinary.BigEndian.PutUint16(data[6:8], sum)
	return append(head, data...)
}

func (p *packetProbe) frame(data []byte, reply bool) []byte {
	udp := make([]byte, 8)
	wirebinary.BigEndian.PutUint16(udp[:2], uint16(p.port))
	wirebinary.BigEndian.PutUint16(udp[2:4], uint16(p.port))
	wirebinary.BigEndian.PutUint16(udp[4:6], uint16(len(data)+8))
	udp = append(udp, data...)
	switch p.kind {
	case ipip:
		return probeV4(udp, 17, reply)
	case sit:
		return probeV6(udp, reply)
	case nestedIP:
		return probeV4(probeV6(udp, reply), 41, reply)
	case gre:
		return append([]byte{0, 0, 8, 0}, probeV4(udp, 17, reply)...)
	default:
		return append([]byte{0, 0, 0x86, 0xdd}, probeV6(udp, reply)...)
	}
}

func (p *packetProbe) echo(ctx context.Context) {
	b := make([]byte, 1400)
	for ctx.Err() == nil {
		n, addr, err := p.conn.ReadFromIP(b)
		if err != nil {
			return
		}
		if !addr.IP.Equal(p.remote.IP) || n < 1056 {
			continue
		}
		data := b[n-1056 : n]
		if !bytes.HasPrefix(data, p.secret) || !bytes.Equal(p.frame(data, false), b[:n]) {
			continue
		}
		p.conn.WriteToIP(p.frame(data, true), p.remote)
	}
}
func (p *packetProbe) measure(ctx context.Context, r *resultRow) error {
	stop := context.AfterFunc(ctx, func() { p.conn.Close() })
	defer stop()
	buf := make([]byte, 1400)
	for i := 0; i < sampleCount; i++ {
		data := append(p.secret, random(1024)...)
		start := time.Now()
		p.conn.SetDeadline(start.Add(1200 * time.Millisecond))
		if _, err := p.conn.WriteToIP(p.frame(data, false), p.remote); err != nil {
			return err
		}
		expected := p.frame(data, true)
		for {
			n, addr, err := p.conn.ReadFromIP(buf)
			if err != nil {
				break
			}
			if addr.IP.Equal(p.remote.IP) && bytes.Equal(expected, buf[:n]) {
				r.Success++
				r.RTT += float64(time.Since(start).Microseconds()) / 1000
				break
			}
		}
	}
	if r.Success == 0 {
		return errors.New("no reply")
	}
	start := time.Now()
	p.conn.SetDeadline(start.Add(2 * time.Second))
	var expected [][]byte
	for range 48 {
		data := append(p.secret, random(1024)...)
		expected = append(expected, p.frame(data, true))
		if _, err := p.conn.WriteToIP(p.frame(data, false), p.remote); err != nil {
			return err
		}
	}
	for len(expected) > 0 {
		n, addr, err := p.conn.ReadFromIP(buf)
		if err != nil {
			return err
		}
		if !addr.IP.Equal(p.remote.IP) {
			continue
		}
		for i, b := range expected {
			if bytes.Equal(b, buf[:n]) {
				expected = append(expected[:i], expected[i+1:]...)
				break
			}
		}
	}
	r.Mbps = float64(48*1024*16) / time.Since(start).Seconds() / 1e6
	return nil
}
