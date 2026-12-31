package main

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"testing"
	"time"
)

func TestStreamPair(t *testing.T) {
	clientCert, clientKey, err := newTunnelCert(nil, x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, serverKey, err := newTunnelCert(net.IPv4(127, 0, 0, 1), x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{rawTCP, tlsIPv4, httpConnect, httpsConnect, ws, wss, sshDirect, sshReverse, tlsReverse} {
		t.Run(kind, func(t *testing.T) {
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			l := link{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Kind: kind}
			secret := random(32)
			server, err := newTLSForward(tlsLinkConfig{link: l, Certificate: serverCert, PrivateKey: serverKey, PeerCert: clientCert, Secret: secret}, !l.reverse())
			if err != nil {
				t.Fatal(err)
			}
			client, err := newTLSForward(tlsLinkConfig{link: l, Certificate: clientCert, PrivateKey: clientKey, PeerCert: serverCert, Secret: secret}, l.reverse())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if l.web() {
				go server.serveWeb(ctx, ln, 14563)
			} else {
				go server.serve(ctx, ln, 14563)
			}
			if l.reverse() {
				go client.runReverse(ctx, 14563)
				client = server
			}
			if _, err := client.check(ctx); err != nil {
				t.Fatal(err)
			}
			dest, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer dest.Close()
			go func() {
				c, e := dest.Accept()
				if e != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				b := make([]byte, 4)
				if _, e = io.ReadFull(c, b); e == nil {
					c.Write(b)
				}
			}()
			c, err := client.dialData(ctx, dest.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = c.Write([]byte("test")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 4)
			if _, err = io.ReadFull(c, b); err != nil || string(b) != "test" {
				t.Fatal(err, string(b))
			}
		})
	}
}
