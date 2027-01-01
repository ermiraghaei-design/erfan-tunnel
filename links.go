package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var validID = regexp.MustCompile("^[0-9a-f]{12}$")

type link struct {
	forwardSpec
	Kind     string `json:"kind,omitempty"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Host     string `json:"host"`
	Source   string `json:"source,omitempty"`
	Port     int    `json:"port"`
	MTU      int    `json:"mtu"`
	Slot     int    `json:"slot"`
	PeerKey  string `json:"peerKey"`
	Disabled bool   `json:"disabled,omitempty"`
}
type storedLink struct {
	link
	PrivateKey string
}
type request struct {
	Action     string
	Link       link
	TLS        *tlsLinkConfig      `json:",omitempty"`
	Credential *sshCredentialInput `json:",omitempty"`
	Tunnel     *tunnelInput        `json:",omitempty"`
}
type response struct {
	PublicKey string
	Error     string
}
type status struct {
	link
	ServerID     string `json:"serverId"`
	Local        string `json:"local"`
	Remote       string `json:"remote"`
	Handshake    int64  `json:"handshake"`
	Received     int64  `json:"received"`
	Sent         int64  `json:"sent"`
	Issue        string `json:"issue,omitempty"`
	ForwardIssue string `json:"forwardIssue,omitempty"`
	Enabled      bool   `json:"enabled,omitempty"`
	Connected    bool   `json:"connected,omitempty"`
	Underlay     string `json:"underlay,omitempty"`
}
type node struct {
	usage         *usageBook
	https         *panelHTTPS
	tests         testState
	c             config
	dir           string
	mu            sync.Mutex
	links         map[string]storedLink
	servers       map[string]serverRecord
	logins        map[string]*pendingLogin
	probes        map[string]*probe
	issues        map[string]string
	forwards      map[string]forwards
	forwardIssues map[string]string
	pending       chan struct{}
	measuring     chan struct{}
	sshForward    *sshForward
	tlsLinks      map[string]*tlsForward
}

func newNode(c config) *node {
	return &node{
		usage: newUsageBook(),
		c:     c, dir: state, links: make(map[string]storedLink), probes: make(map[string]*probe),
		servers: make(map[string]serverRecord), logins: make(map[string]*pendingLogin),
		issues: make(map[string]string), forwards: make(map[string]forwards),
		forwardIssues: make(map[string]string), pending: make(chan struct{}, 1), measuring: make(chan struct{}, 1),
		tlsLinks: make(map[string]*tlsForward),
	}
}
func (l link) dev() string            { return "et" + l.ID }
func (n *node) file(id string) string { return filepath.Join(n.dir, id+".link") }
func (l link) ips(role string) (string, string) {
	base := l.Slot * 4
	a := fmt.Sprintf("10.203.%d.%d", base/256, base%256+1)
	b := fmt.Sprintf("10.203.%d.%d", base/256, base%256+2)
	if l.isLocal() {
		if l.isV6() {
			a = fmt.Sprintf("fd75:3894:6a83:%x::1", l.Slot+1)
			b = fmt.Sprintf("fd75:3894:6a83:%x::2", l.Slot+1)
		} else {
			a = fmt.Sprintf("10.249.%d.%d", base/256, base%256+1)
			b = fmt.Sprintf("10.249.%d.%d", base/256, base%256+2)
		}
	}
	if role == "iran" {
		return a, b
	}
	return b, a
}

const directWG = "wireguard"
const reverseWG = "wireguard-reverse"

func (l link) initiates(role string) bool {
	return (role == "iran") != (l.Kind == reverseWG)
}

func (l link) valid() bool {
	if l.isLocal() {
		return validID.MatchString(l.ID) && publicIPv4(l.Source) && publicIPv4(l.Host) && len(l.Name) <= 128 &&
			l.Port == 0 && l.MTU >= 1280 && l.MTU <= l.maxMTU() && l.Slot >= 0 && l.Slot < 16384 && l.PeerKey == ""
	}
	if l.Kind != "" && l.Kind != directWG && l.Kind != reverseWG {
		return false
	}
	k, err := wgtypes.ParseKey(l.PeerKey)
	return err == nil && k != (wgtypes.Key{}) && validID.MatchString(l.ID) && validIP(l.Host) && len(l.Name) <= 128 && l.Port >= 1024 && l.Port <= 65535 && l.MTU >= 1280 && l.MTU <= 1420 && l.Slot >= 0 && l.Slot < 16384
}
func (n *node) conflict(l link) bool {
	if n.sshForward != nil && l.ID == n.sshForward.id || n.tlsLinks[l.ID] != nil {
		return true
	}
	for _, other := range n.links {
		if l.ID == other.ID || l.Slot == other.Slot {
			return true
		}
		if l.isLocal() || other.isLocal() {
			if l.Kind == other.Kind && serverID(l.Host) == serverID(other.Host) {
				return true
			}
			continue
		}
		sameListener := !l.initiates(n.c.Role) && !other.initiates(n.c.Role)
		samePeerListener := l.initiates(n.c.Role) && other.initiates(n.c.Role) && serverID(l.Host) == serverID(other.Host)
		if (sameListener || samePeerListener) && other.Port == l.Port {
			return true
		}
	}
	return false
}
func (n *node) activate(s storedLink) error {
	if s.Disabled {
		return nil
	}
	if err := n.upLink(s); err != nil {
		return err
	}
	a, b := s.ips(n.c.Role)
	p, err := startProbe(a, b)
	if err != nil {
		n.downLink(s)
		return err
	}
	n.probes[s.ID] = p
	if s.isLocal() {
		p.monitor(a, b)
	}
	return nil
}

// Caller holds n.mu or is restoring links before the service starts.
func (n *node) applyForwards(s storedLink, persist bool) error {
	keys, err := s.parse(n.c.Port)
	if err != nil {
		return err
	}
	save := func() error {
		if persist {
			return writeJSON(n.file(s.ID), s)
		}
		return nil
	}
	if n.c.Role == "iran" && !s.Disabled {
		local, remote := s.ips("iran")
		path := forwardingPath{local: local, remote: remote, device: n.device(s.link), usage: n.usage, https: n.https}
		group, err := n.forwards[s.ID].replace(path, keys, save)
		if err != nil {
			return err
		}
		n.forwards[s.ID] = group
	} else if err := save(); err != nil {
		return err
	}
	n.links[s.ID] = s
	delete(n.forwardIssues, s.ID)
	return nil
}

func (n *node) updatePorts(id, expectedPeer string, spec forwardSpec) error {
	return n.updateTunnel(id, expectedPeer, spec, "")
}

func (n *node) updateTunnel(id, expectedPeer string, spec forwardSpec, name string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, ok := n.links[id]
	if !ok || expectedPeer != s.PeerKey {
		return errors.New("مشخصات تونل مطابقت ندارد.")
	}
	if n.probes[id] == nil && !s.Disabled && spec.Ports != "" {
		return errors.New("رابط تونل فعال نیست.")
	}
	s.forwardSpec = spec
	if name != "" {
		s.Name = name
	}
	return n.applyForwards(s, true)
}
func (n *node) add(s storedLink) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !s.valid() || n.conflict(s.link) {
		return errors.New("آدرس داخلی یا پورت تونل تکراری است. پورت دیگری را امتحان کنید.")
	}
	if err := n.activate(s); err != nil {
		return fmt.Errorf("راه‌اندازی رابط تونل انجام نشد (%w)", err)
	}
	if err := n.applyForwards(s, true); err != nil {
		n.deactivate(s)
		return err
	}
	return nil
}
func (n *node) restore() error {
	if err := n.loadServers(); err != nil {
		return err
	}
	paths, err := filepath.Glob(filepath.Join(n.dir, "*.link"))
	if err != nil {
		return err
	}
	for _, path := range paths {
		var s storedLink
		if e := readJSON(path, &s); e != nil || !s.valid() || path != n.file(s.ID) || n.conflict(s.link) {
			log.Printf("Ignoring invalid link file: %s", path)
			continue
		}
		n.links[s.ID] = s
		if err := n.activate(s); err != nil {
			n.issues[s.ID] = err.Error()
			log.Printf("Link %s: %v", s.ID, err)
		} else if err := n.applyForwards(s, false); err != nil {
			n.forwardIssues[s.ID] = err.Error()
			log.Printf("Port forwarding %s: %v", s.ID, err)
		}
	}
	return nil
}
func (n *node) remove(id string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if t := n.tlsLinks[id]; t != nil {
		if err := os.Remove(n.tlsFile(id)); err != nil {
			return err
		}
		t.stop()
		delete(n.tlsLinks, id)
		return nil
	}
	s, ok := n.links[id]
	if !ok {
		return errors.New("تونل پیدا نشد")
	}
	if err := n.deactivate(s); err != nil {
		return err
	}
	delete(n.forwardIssues, id)
	if err := os.Remove(n.file(s.ID)); err != nil {
		return err
	}
	delete(n.links, id)
	delete(n.issues, id)
	return nil
}
func (n *node) snapshot() []status {
	n.mu.Lock()
	defer n.mu.Unlock()
	result := make([]status, 0, len(n.links)+len(n.tlsLinks))
	for _, s := range n.links {
		a, b := s.ips(n.c.Role)
		st := status{link: s.link, ServerID: serverID(s.Host), Local: a, Remote: b, Issue: n.issues[s.ID], ForwardIssue: n.forwardIssues[s.ID]}
		if st.Kind == "" {
			st.Kind = directWG
		}
		if s.isLocal() {
			st.Enabled = !s.Disabled
			if p := n.probes[s.ID]; p != nil {
				st.Handshake = p.last.Load()
				st.Connected = time.Now().Unix()-st.Handshake < 40
				localStats(&st, n.device(s.link))
			}
			if s.Kind == nestedIP {
				st.Underlay, _ = n.underlay(s.link).ips(n.c.Role)
			}
		} else if st.Issue == "" {
			stats(&st)
		}
		result = append(result, st)
	}
	if n.sshForward != nil {
		result = append(result, n.sshForward.view())
	}
	for _, t := range n.tlsLinks {
		c := t.config
		result = append(result, status{link: c.link, ServerID: serverID(c.Host), Enabled: c.Enabled,
			Connected: c.Enabled && t.online.Load(), ForwardIssue: t.issue})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}
func (n *node) accept(req request) response {
	switch req.Action {
	case "":
		return response{}
	case "ports":
		if n.c.Role != "iran" {
			return response{Error: "برای فوروارد باید به سرور ایران وصل شوید."}
		}
		if err := n.updatePorts(req.Link.ID, req.Link.PeerKey, req.Link.forwardSpec); err != nil {
			return response{Error: err.Error()}
		}
		return response{}
	case "remove":
		if err := n.remove(req.Link.ID); err != nil {
			return response{Error: err.Error()}
		}
		return response{}
	case "add":
		if req.Link.isLocal() {
			if err := n.add(storedLink{link: req.Link}); err != nil {
				return response{Error: err.Error()}
			}
			return response{}
		}
		priv, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return response{Error: "key generation failed"}
		}
		if err = n.add(storedLink{req.Link, priv.String()}); err != nil {
			return response{Error: err.Error()}
		}
		return response{PublicKey: priv.PublicKey().String()}
	case "tls-add":
		if n.c.Role != "abroad" || req.TLS == nil {
			return response{Error: "گیرندهٔ TLS باید روی سرور خارج راه‌اندازی شود."}
		}
		if err := n.addTLS(*req.TLS); err != nil {
			return response{Error: err.Error()}
		}
		return response{}
	case "create":
		if n.c.Port == 0 || req.Tunnel == nil {
			return response{Error: "panel required"}
		}
		select {
		case n.pending <- struct{}{}:
			defer func() { <-n.pending }()
		default:
			return response{Error: "panel busy"}
		}
		id, err := n.createTunnel(*req.Tunnel, "")
		if err != nil {
			return response{Error: err.Error()}
		}
		return response{PublicKey: id}
	case "inspect":
		if n.c.Port == 0 {
			return response{Error: "panel required"}
		}
		data, err := json.Marshal(n.snapshot())
		if err != nil {
			return response{Error: err.Error()}
		}
		return response{PublicKey: string(data)}
	case "benchmark-report":
		if n.c.Port == 0 {
			return response{Error: "panel required"}
		}
		return response{PublicKey: n.reportJSON()}
	case "ssh-remember", "ssh-check":
		if n.c.Port == 0 || req.Credential == nil {
			return response{Error: "panel required"}
		}
		select {
		case n.pending <- struct{}{}:
			defer func() { <-n.pending }()
		default:
			return response{Error: "panel busy"}
		}
		if req.Action == "ssh-remember" {
			if err := n.rememberSSH(req.Credential.ID, req.Credential.Password); err != nil {
				return response{Error: err.Error()}
			}
			return response{}
		}
		s, err := n.server(req.Credential.ID)
		if err != nil {
			return response{Error: err.Error()}
		}
		conn, err := n.serverConnection(s, "", "")
		if err != nil {
			return response{Error: err.Error()}
		}
		conn.Close()
		return response{PublicKey: "SSH login verified"}
	}
	return response{Error: "invalid request"}
}
func (n *node) handleControl(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	var req request
	if json.NewDecoder(c).Decode(&req) == nil {
		json.NewEncoder(c).Encode(n.accept(req))
	}
}
func control(payload []byte) (string, error) {
	var c net.Conn
	var err error
	for range 40 {
		c, err = net.DialTimeout("unix", controlSocket, time.Second)
		if err == nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err = c.Write(append(payload, '\n')); err != nil {
		return "", err
	}
	var r response
	if err = json.NewDecoder(c).Decode(&r); err != nil {
		return "", err
	}
	if r.Error != "" {
		return "", errors.New(r.Error)
	}
	return r.PublicKey, nil
}
func (n *node) stopLinks() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.sshForward != nil {
		n.sshForward.mu.Lock()
		n.sshForward.stop()
		n.sshForward.mu.Unlock()
	}
	for _, t := range n.tlsLinks {
		t.stop()
	}
	for id := range n.logins {
		n.dropLogin(id)
	}
	for id, s := range n.links {
		if err := n.deactivate(s); err != nil {
			log.Print(err)
		}
		delete(n.links, id)
	}
}
func serve(c config) error {
	n := newNode(c)
	if c.Port != 0 {
		n.https = newPanelHTTPS(n.dir, c.Port)
		if err := n.usage.load(n.dir); err != nil {
			return err
		}
		done := make(chan struct{})
		go func() {
			tick := time.NewTicker(5 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-done:
					return
				case <-tick.C:
					if err := n.usage.flush(); err != nil {
						log.Print("traffic: ", err)
					}
				}
			}
		}()
		defer func() {
			close(done)
			if err := n.usage.flush(); err != nil {
				log.Print("traffic: ", err)
			}
		}()
	}
	if err := n.restore(); err != nil {
		return err
	}
	defer n.stopLinks()
	if err := n.restoreTLS(); err != nil {
		return err
	}
	sshForward, err := n.loadSSHForward()
	if err != nil {
		log.Printf("IPv6 SSH forward: %v", err)
	}
	n.sshForward = sshForward
	var listener net.Listener
	var server *http.Server
	if c.Port != 0 {
		pair, err := tls.X509KeyPair(c.Cert, c.Key)
		if err != nil {
			return err
		}
		server = &http.Server{Handler: newHandler(n), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 4 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
		tlsConfig := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
		tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return n.https.certificateFor(hello, &pair)
		}
		listener, err = tls.Listen("tcp", fmt.Sprintf(":%d", c.Port), tlsConfig)
		if err != nil {
			return err
		}
		defer listener.Close()
	}
	os.Remove(controlSocket)
	socket, err := net.Listen("unix", controlSocket)
	if err != nil {
		return err
	}
	defer socket.Close()
	go func() {
		for {
			conn, err := socket.Accept()
			if err != nil {
				return
			}
			go n.handleControl(conn)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(stop)
	failure := make(chan error, 1)
	if server != nil {
		go func() { failure <- server.Serve(listener) }()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go n.https.maintain(ctx, func() bool {
			protocol := n.forwardedPorts()[80]
			return protocol == "tcp" || protocol == "both"
		})
	}
	select {
	case <-stop:
		return nil
	case err := <-failure:
		return err
	}
}

func (n *node) plan(in target) (link, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = in.Host
	}
	l := link{ID: hex.EncodeToString(random(6)), Name: name, Host: in.Host, Port: in.Port, MTU: in.MTU, Kind: in.Kind, forwardSpec: in.forwardSpec}
	if l.isLocal() {
		l.Source = n.c.IP
	}
	if l.Kind == ipip {
		l.Slot = n.underlay(l).Slot
		if n.conflict(l) {
			return link{}, errors.New("این مسیر IPv4 از قبل ثبت شده یا شبکهٔ داخلی آن اشغال است.")
		}
		return l, nil
	}
	for range 64 {
		seed := random(2)
		l.Slot = (int(seed[0])*256 + int(seed[1])) % 16384
		if !n.conflict(l) {
			return l, nil
		}
	}
	return link{}, errors.New("پورت UDP در حال استفاده است. پورت دیگری وارد کنید.")
}
