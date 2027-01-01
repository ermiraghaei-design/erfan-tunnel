package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Only storedServer serializes the encrypted SSH credential.
type serverRecord struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	SSHPort     int    `json:"sshPort"`
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
	secret      []byte
}
type serverView struct {
	serverRecord
	Ready bool `json:"ready"`
	Saved bool `json:"saved"`
	Count int  `json:"count"`
}
type serverInput struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	SSHPort     int    `json:"sshPort"`
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
	Password    string `json:"password"`
	Remember    bool   `json:"remember"`
}
type tunnelInput struct {
	ServerID string `json:"serverId"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Port     int    `json:"port"`
	MTU      int    `json:"mtu"`
	Password string `json:"password"`
	forwardSpec
}

func canonicalHost(host string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return ""
	}
	return ip.String()
}
func serverID(host string) string {
	h := sha256.Sum256([]byte(canonicalHost(host)))
	return hex.EncodeToString(h[:12])
}

func (s serverRecord) target(password string) target {
	return target{Name: s.Name, Host: s.Host, SSHPort: s.SSHPort, User: s.User, Fingerprint: s.Fingerprint, Password: password}
}
func (in serverInput) record() serverRecord {
	host := canonicalHost(in.Host)
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = host
	}
	return serverRecord{ID: serverID(host), Host: host, Name: name, SSHPort: in.SSHPort, User: in.User, Fingerprint: in.Fingerprint}
}

func (n *node) serverFile(id string) string { return filepath.Join(n.dir, id+".server") }
func (n *node) loadServers() error {
	paths, err := filepath.Glob(filepath.Join(n.dir, "*.server"))
	if err != nil {
		return err
	}
	for _, path := range paths {
		var disk storedServer
		if err := readJSON(path, &disk); err != nil {
			return err
		}
		item := disk.serverRecord
		item.secret = disk.Secret
		if item.ID != serverID(item.Host) || path != n.serverFile(item.ID) || !validIP(item.Host) || !userPattern.MatchString(item.User) || item.SSHPort < 1 || item.SSHPort > 65535 {
			return errors.New("invalid server record: " + filepath.Base(path))
		}
		n.servers[item.ID] = item
	}
	return nil
}

// For older links, derive a placeholder from the peer IP without touching keys,
// interface names or the original .link file. Only a verified record can provision.
func (n *node) catalog(session string) []serverView {
	n.mu.Lock()
	defer n.mu.Unlock()
	rows := map[string]serverView{}
	for id, s := range n.servers {
		cached := n.logins[id]
		saved := len(s.secret) != 0
		rows[id] = serverView{serverRecord: s, Saved: saved, Ready: saved || cached != nil && cached.session == session && time.Now().Before(cached.until)}
	}
	countLink := func(host string) {
		id := serverID(host)
		row, ok := rows[id]
		if !ok {
			row.serverRecord = serverRecord{ID: id, Name: canonicalHost(host), Host: canonicalHost(host), User: "root", SSHPort: 22}
		}
		row.Count++
		rows[id] = row
	}
	for _, s := range n.links {
		countLink(s.Host)
	}
	if n.sshForward != nil {
		countLink(n.sshForward.view().Host)
	}
	for _, t := range n.tlsLinks {
		countLink(t.config.Host)
	}
	out := make([]serverView, 0, len(rows))
	for _, r := range rows {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].ID < out[j].ID
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (n *node) removeServer(id string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.servers[id]; !ok {
		return errors.New("سرور ثبت‌شده پیدا نشد.")
	}
	if n.sshForward != nil && n.sshForward.view().ServerID == id {
		return errors.New("این سرور مقصد تونل SSH پنل است.")
	}
	for _, t := range n.tlsLinks {
		if serverID(t.config.Host) == id {
			return errors.New("ابتدا تونل‌های وابسته به این سرور را حذف کنید.")
		}
	}
	for _, s := range n.links {
		if serverID(s.Host) == id {
			return errors.New("ابتدا تونل‌های وابسته به این سرور را حذف کنید.")
		}
	}
	if err := os.Remove(n.serverFile(id)); err != nil {
		return err
	}
	n.dropLogin(id)
	delete(n.servers, id)
	return nil
}

// A newly verified connection can be used once by the same panel login. It
// expires after five minutes even if the browser leaves without signing out.
type pendingLogin struct {
	session string
	client  *ssh.Client
	until   time.Time
	timer   *time.Timer
}

const reuseTime = 5 * time.Minute

func (n *node) dropLogin(id string) {
	if old := n.logins[id]; old != nil {
		delete(n.logins, id)
		old.timer.Stop()
		old.client.Close()
	}
}
func (n *node) logout(session string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, login := range n.logins {
		if session == "" || login.session == session {
			n.dropLogin(id)
		}
	}
}
func (n *node) saveServer(s serverRecord, session string, conn *ssh.Client) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := writeJSON(n.serverFile(s.ID), storedServer{serverRecord: s, Secret: s.secret}); err != nil {
		return err
	}
	n.servers[s.ID] = s
	n.dropLogin(s.ID)
	if conn != nil {
		login := &pendingLogin{session: session, client: conn, until: time.Now().Add(reuseTime)}
		n.logins[s.ID] = login
		login.timer = time.AfterFunc(reuseTime, func() {
			n.mu.Lock()
			defer n.mu.Unlock()
			if n.logins[s.ID] == login {
				n.dropLogin(s.ID)
			}
		})
	}
	return nil
}

func (n *node) register(ctx context.Context, in serverInput, session string) (string, error) {
	item := in.record()
	if err := item.target(in.Password).validate(n.c, true); err != nil {
		return "", err
	}
	n.mu.Lock()
	_, exists := n.servers[item.ID]
	n.mu.Unlock()
	if in.ID != "" && in.ID != item.ID {
		return "", errors.New("برای IP جدید، یک سرور جدا ثبت کنید.")
	}
	if in.ID == "" && exists {
		return "", errors.New("این IP قبلاً ثبت شده است. از ویرایش سرور استفاده کنید.")
	}
	conn, _, err := connect(item.target(in.Password), false)
	if err != nil {
		return "", err
	}
	if err = deploy(ctx, conn, n.c, item.prefix()); err != nil {
		conn.Close()
		return "", err
	}
	if in.Remember {
		item.secret, err = n.encryptPassword(item, in.Password)
		if err != nil {
			conn.Close()
			return "", err
		}
	}
	if err = n.saveServer(item, session, conn); err != nil {
		conn.Close()
		return "", err
	}
	return item.ID, nil
}
func (s serverRecord) prefix() string {
	if s.User == "root" {
		return ""
	}
	return "sudo -n "
}
func (n *node) server(id string) (serverRecord, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, ok := n.servers[id]
	if !ok || s.Fingerprint == "" {
		return serverRecord{}, errors.New("ابتدا مشخصات SSH این سرور را در بخش سرورها تأیید کنید.")
	}
	return s, nil
}

var needLogin = errors.New("برای ادامه رمز SSH سرور انتخابی را وارد کنید.")

var peerPatchVersion = regexp.MustCompile(`^v0\.6\.(0|[1-9][0-9]*)$`)

func compatiblePeerVersion(peer string) bool {
	switch peer {
	case version, "v0.5.2", "v0.5.1", legacyPeer, "v0.4.0":
		return true
	default:
		return peerPatchVersion.MatchString(peer)
	}
}

func (n *node) serverConnection(s serverRecord, session, password string) (*ssh.Client, error) {
	n.mu.Lock()
	pending := n.logins[s.ID]
	if password == "" && pending != nil && pending.session == session && time.Now().Before(pending.until) {
		delete(n.logins, s.ID)
		pending.timer.Stop()
	} else {
		pending = nil
	}
	n.mu.Unlock()
	var conn *ssh.Client
	if pending != nil {
		conn = pending.client
	} else {
		automatic := password == ""
		if automatic {
			var err error
			password, err = n.savedPassword(s)
			if err != nil {
				return nil, err
			}
		}
		in := s.target(password)
		if err := in.validate(n.c, true); err != nil {
			return nil, err
		}
		var err error
		conn, _, err = connect(in, false)
		if err != nil {
			if automatic {
				return nil, needLogin
			}
			return nil, err
		}
	}
	current, err := runRemote(conn, s.prefix()+binary+" version", nil)
	if err != nil || !compatiblePeerVersion(current) {
		conn.Close()
		if pending != nil && err != nil {
			return nil, needLogin
		}
		return nil, errors.New("نسخه و دسترسی سرویس را در بخش سرورها بررسی کنید.")
	}
	return conn, nil
}

func (n *node) createTunnel(req tunnelInput, session string) (string, error) {
	s, err := n.server(req.ServerID)
	if err != nil {
		return "", err
	}
	isTLS := (link{Kind: req.Kind}).stream()
	local := link{Kind: req.Kind}
	if local.isLocal() {
		if n.c.Role != "iran" || !publicIPv4(s.Host) || !publicIPv4(n.c.IP) {
			return "", errors.New("برای این روش، پنل ایران و سرور خارج هر دو باید IPv4 عمومی داشته باشند.")
		}
		req.Port = 0
		req.MTU = local.maxMTU()
	}
	if (req.Kind != directWG && req.Kind != reverseWG && !isTLS && !local.isLocal()) || (!local.isLocal() && (req.Port < 1024 || req.Port > 65535)) ||
		(!isTLS && !local.isLocal() && (req.MTU < 1280 || req.MTU > 1420)) || len(req.Name) > 128 {
		return "", errors.New("نوع تونل، نام، پورت UDP یا MTU معتبر نیست.")
	}
	if _, err := req.parse(n.c.Port); err != nil {
		return "", err
	}
	if isTLS {
		return n.provisionTLS(s, req, session)
	}
	if req.Kind == reverseWG && req.Protocol != "tcp" && req.Ports != "" {
		for _, p := range strings.Split(req.Ports, ",") {
			if p == strconv.Itoa(req.Port) {
				return "", errors.New("پورت UDP تونل معکوس نمی‌تواند هم‌زمان فوروارد شود.")
			}
		}
	}
	in := s.target("")
	in.Kind, in.Port, in.MTU, in.forwardSpec = req.Kind, req.Port, req.MTU, req.forwardSpec
	if label := strings.TrimSpace(req.Name); label != "" {
		in.Name = label
	}
	l, err := n.plan(in)
	if err != nil {
		return "", err
	}
	conn, err := n.serverConnection(s, session, req.Password)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return n.provision(l, conn, s.prefix())
}
