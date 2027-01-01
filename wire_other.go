//go:build !linux

package main

import (
	"context"
	"errors"
	"net"
	"time"
)

func serverTraffic() *traffic                          { return nil }
func wirePort(string) (int, error)                     { return 0, errUnsupported }
func updateWirePeer(storedLink, string) error          { return errUnsupported }
func startWireHandshake(storedLink) error              { return errUnsupported }
func awaitWireHandshake(context.Context, string) error { return errUnsupported }
func upWire(storedLink, string, time.Duration) error   { return errUnsupported }

func bindDevice(*net.Dialer, string) {}

func up(storedLink, string) error                          { return errors.New("Linux required") }
func down(storedLink) error                                { return errors.New("Linux required") }
func stats(st *status)                                     { st.Issue = "Linux required" }
func (n *node) upLocal(link, string, string, string) error { return errors.New("Linux required") }
func (n *node) downLocal(link) error                       { return errors.New("Linux required") }
func localStats(st *status, _ string)                      { st.Issue = "Linux required" }
