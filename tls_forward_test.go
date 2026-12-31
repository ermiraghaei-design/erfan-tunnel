package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestTLSForwardIPv6AuthenticatesPeerAndRelaysToIPv4Loopback(t *testing.T) {
	listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer listener.Close()
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if data, err := io.ReadAll(c); err == nil {
			c.Write(data)
		}
	}()

	clientCert, clientKey, err := newTunnelCert(nil, x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, serverKey, err := newTunnelCert(net.IPv6loopback, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	l := link{Host: "::1", Port: listener.Addr().(*net.TCPAddr).Port, Kind: tlsIPv6}
	server, err := newTLSForward(tlsLinkConfig{link: l, Certificate: serverCert, PrivateKey: serverKey, PeerCert: clientCert}, true)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newTLSForward(tlsLinkConfig{link: l, Certificate: clientCert, PrivateKey: clientKey, PeerCert: serverCert}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	go server.serve(ctx, listener, 14563)
	if _, err := client.check(ctx); err != nil {
		t.Fatal(err)
	}

	untrusted := &tlsForward{address: client.address, identity: client.identity.Clone()}
	untrusted.identity.Certificates = nil
	untrusted.identity.ClientSessionCache = nil
	if _, err := untrusted.check(ctx); err == nil {
		t.Fatal("the receiver accepted a client without its pinned certificate")
	}

	port := backend.Addr().(*net.TCPAddr).Port
	c, err := client.dialData(ctx, "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "forwarded data"); err != nil {
		t.Fatal(err)
	}
	if err := c.(*tls.Conn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(c)
	if err != nil || string(reply) != "forwarded data" {
		t.Fatalf("received %q, error: %v", reply, err)
	}
}
