package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"sync/atomic"
	"time"
)

// Both sockets bind exclusively to the private point-to-point IP.
const probePort = "39475"
const testSize = 8 << 20

type probe struct {
	udp  *net.UDPConn
	tcp  net.Listener
	done chan struct{}
	last atomic.Int64
}
type measurement struct {
	RTT    float64 `json:"rtt"`
	Jitter float64 `json:"jitter"`
	Lost   int     `json:"lost"`
	Mbps   float64 `json:"mbps"`
}

func (p *probe) close() { close(p.done); p.udp.Close(); p.tcp.Close() }
func (p *probe) monitor(local, remote string) {
	go func() {
		ticker := time.NewTicker(12 * time.Second)
		defer ticker.Stop()
		for {
			dialer := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(local)}, Timeout: time.Second}
			c, err := dialer.Dial("udp", net.JoinHostPort(remote, probePort))
			if err == nil {
				buf := random(24)
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err = c.Write(buf); err == nil {
					reply := make([]byte, 24)
					if count, err := c.Read(reply); err == nil && count == len(buf) && bytes.Equal(buf, reply) {
						p.last.Store(time.Now().Unix())
					}
				}
				c.Close()
			}
			select {
			case <-p.done:
				return
			case <-ticker.C:
			}
		}
	}()
}
func startProbe(local, remote string) (*probe, error) {
	addr := net.JoinHostPort(local, probePort)
	u, _ := net.ResolveUDPAddr("udp", addr)
	udp, err := net.ListenUDP("udp", u)
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		udp.Close()
		return nil, err
	}
	p := &probe{udp: udp, tcp: tcp, done: make(chan struct{})}
	go func() {
		b := make([]byte, 64)
		for {
			n, from, err := udp.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n == 24 && from.IP.String() == remote {
				udp.WriteToUDP(b[:n], from)
			}
		}
	}()
	go func() {
		block := make([]byte, 32768)
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(14 * time.Second))
			if c.RemoteAddr().(*net.TCPAddr).IP.String() == remote {
				var b [1]byte
				if _, err = io.ReadFull(c, b[:]); err == nil && b[0] == 1 {
					for range testSize / len(block) {
						if _, err = c.Write(block); err != nil {
							break
						}
					}
				}
			}
			c.Close()
		}
	}()
	return p, nil
}
func measure(local, remote string) (measurement, error) {
	return measureContext(context.Background(), local, remote)
}

func measureContext(ctx context.Context, local, remote string) (measurement, error) {
	var m measurement
	ip := net.ParseIP(local)
	addr := net.JoinHostPort(remote, probePort)
	dial := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.UDPAddr{IP: ip}}
	c, err := dial.DialContext(ctx, "udp", addr)
	if err != nil {
		return m, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	var prev float64
	b := make([]byte, 64)
	count := 0
	for range 8 {
		if ctx.Err() != nil {
			return m, ctx.Err()
		}
		buf := random(24)
		start := time.Now()
		c.SetDeadline(start.Add(1200 * time.Millisecond))
		if _, err = c.Write(buf); err != nil {
			m.Lost++
			continue
		}
		for {
			n, err := c.Read(b)
			if err != nil {
				m.Lost++
				break
			}
			if !bytes.Equal(b[:n], buf) {
				continue
			}
			ms := float64(time.Since(start)) / float64(time.Millisecond)
			m.RTT += ms
			if count > 0 {
				m.Jitter += math.Abs(ms - prev)
			}
			prev = ms
			count++
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if count == 0 {
		return m, errors.New("پاسخی دریافت نشد. پورت UDP روی سرور خارج و فایروال دو سمت را بررسی کنید.")
	}
	m.RTT /= float64(count)
	if count > 1 {
		m.Jitter /= float64(count - 1)
	}
	dial.LocalAddr = &net.TCPAddr{IP: ip}
	tcp, err := dial.DialContext(ctx, "tcp", addr)
	if err == nil {
		defer tcp.Close()
		stopTCP := context.AfterFunc(ctx, func() { tcp.Close() })
		defer stopTCP()
		start := time.Now()
		tcp.SetDeadline(start.Add(12 * time.Second))
		if _, err = tcp.Write([]byte{1}); err == nil {
			n, _ := io.CopyN(io.Discard, tcp, testSize)
			if n >= 65536 {
				m.Mbps = float64(n) * 8 / time.Since(start).Seconds() / 1e6
			}
		}
	}
	return m, nil
}
