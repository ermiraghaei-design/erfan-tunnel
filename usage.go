package main

import (
	"errors"
	"html/template"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type traffic struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
}

func (t traffic) total() int64 { return t.Upload + t.Download }

type customer struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Ports []int  `json:"ports"`
	Limit int64  `json:"limit"`
	Used  int64  `json:"used"`
	Token string `json:"token"`
}

type usageFile struct {
	Ports  map[int]traffic     `json:"ports"`
	Groups map[string]customer `json:"groups"`
	Since  int64               `json:"since"`
}

type usageBook struct {
	mu sync.Mutex
	usageFile
	path     string
	owners   map[int]string
	reserved map[string]int64
	dirty    bool
}

func newUsageBook() *usageBook {
	return &usageBook{
		usageFile: usageFile{Ports: map[int]traffic{}, Groups: map[string]customer{}, Since: time.Now().Unix()},
		owners:    map[int]string{}, reserved: map[string]int64{},
	}
}

func (b *usageBook) load(dir string) error {
	b.path = filepath.Join(dir, "traffic.json")
	if err := readJSON(b.path, &b.usageFile); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		return writeJSON(b.path, b.usageFile)
	}
	if b.Ports == nil || b.Groups == nil {
		return errors.New("invalid traffic record")
	}
	for id, g := range b.Groups {
		if g.ID != id || g.Token == "" || g.Used < 0 || g.Limit < 0 {
			return errors.New("invalid customer record")
		}
		for _, p := range g.Ports {
			if b.owners[p] != "" || p < 1 || p > 65535 {
				return errors.New("invalid port assignment")
			}
			b.owners[p] = id
		}
	}
	return nil
}

func (b *usageBook) flush() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.dirty || b.path == "" {
		return nil
	}
	if err := writeJSON(b.path, b.usageFile); err != nil {
		return err
	}
	b.dirty = false
	return nil
}

type groupInput struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Ports  []int  `json:"ports"`
	Limit  int64  `json:"limit"`
	Rotate bool   `json:"rotate"`
}

func (b *usageBook) saveGroup(in groupInput, remove bool, allowed map[int]bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	old, exists := b.Groups[in.ID]
	if in.ID != "" && !exists {
		return errors.New("گروه پیدا نشد.")
	}
	if remove && !exists {
		return errors.New("گروه پیدا نشد.")
	}
	if !remove {
		in.Name = strings.TrimSpace(in.Name)
		if in.Name == "" || utf8.RuneCountInString(in.Name) > 64 || in.Limit < 0 || in.Limit > 9000000000000000 || len(in.Ports) == 0 || len(in.Ports) > 512 {
			return errors.New("نام، پورت‌ها یا سقف ترافیک معتبر نیست.")
		}
		seen := map[int]bool{}
		for _, p := range in.Ports {
			if !allowed[p] && (!exists || b.owners[p] != in.ID) || seen[p] || p < 1 || p > 65535 {
				return errors.New("یکی از پورت‌ها در فهرست فوروارد نیست یا تکراری است.")
			}
			if owner := b.owners[p]; owner != "" && owner != in.ID {
				return errors.New("این پورت به گروه دیگری اختصاص دارد.")
			}
			seen[p] = true
		}
		sort.Ints(in.Ports)
	}
	next := old
	if !exists {
		next.ID = token(12)
	}
	if !exists || in.Rotate {
		next.Token = token(32)
	}
	next.Name, next.Ports, next.Limit = in.Name, in.Ports, in.Limit
	if remove {
		delete(b.Groups, in.ID)
	} else {
		b.Groups[next.ID] = next
	}
	if b.path != "" {
		if err := writeJSON(b.path, b.usageFile); err != nil {
			if exists {
				b.Groups[in.ID] = old
			} else {
				delete(b.Groups, next.ID)
			}
			return err
		}
	}
	for _, p := range old.Ports {
		delete(b.owners, p)
	}
	if !remove {
		for _, p := range next.Ports {
			b.owners[p] = next.ID
		}
	}
	b.dirty = false
	return nil
}

// Account only successfully forwarded payload bytes. Reservations enforce
// the shared cap even when both directions and several ports write at once.
type meter struct {
	book *usageBook
	port int
}

var errQuota = errors.New("traffic limit reached")

func (m meter) write(data []byte, upload, datagram bool, send func([]byte) (int, error)) (int, error) {
	if m.book == nil {
		return send(data)
	}
	b := m.book
	b.mu.Lock()
	id := b.owners[m.port]
	g := b.Groups[id]
	size := len(data)
	if g.Limit > 0 {
		left := g.Limit - g.Used - b.reserved[id]
		if left <= 0 || datagram && left < int64(size) {
			b.mu.Unlock()
			return 0, errQuota
		}
		if left < int64(size) {
			size = int(left)
		}
	}
	if id != "" {
		b.reserved[id] += int64(size)
	}
	b.mu.Unlock()
	n, err := send(data[:size])
	b.mu.Lock()
	if id != "" {
		b.reserved[id] -= int64(size)
		if b.reserved[id] == 0 {
			delete(b.reserved, id)
		}
		if current, ok := b.Groups[id]; ok {
			current.Used += int64(n)
			b.Groups[id] = current
		}
	}
	stats := b.Ports[m.port]
	if upload {
		stats.Upload += int64(n)
	} else {
		stats.Download += int64(n)
	}
	b.Ports[m.port] = stats
	if n > 0 {
		b.dirty = true
	}
	b.mu.Unlock()
	if err == nil && size < len(data) {
		err = errQuota
	}
	return n, err
}

type measuredWriter struct {
	meter  meter
	upload bool
	dst    net.Conn
}

func (w measuredWriter) Write(data []byte) (int, error) {
	return w.meter.write(data, w.upload, false, w.dst.Write)
}

type portUsage struct {
	Port int `json:"port"`
	traffic
	Owner    string `json:"owner,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

func (n *node) trafficSnapshot() map[string]any {
	available := n.forwardedPorts()
	b := n.usage
	b.mu.Lock()
	defer b.mu.Unlock()
	groups := make([]customer, 0, len(b.Groups))
	for _, g := range b.Groups {
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	ports := map[int]portUsage{}
	var total traffic
	for p, t := range b.Ports {
		ports[p] = portUsage{Port: p, traffic: t, Owner: b.owners[p]}
		total.Upload += t.Upload
		total.Download += t.Download
	}
	for p, id := range b.owners {
		ports[p] = portUsage{Port: p, traffic: b.Ports[p], Owner: id}
	}
	for p, protocol := range available {
		ports[p] = portUsage{Port: p, traffic: b.Ports[p], Owner: b.owners[p], Protocol: protocol}
	}
	rows := make([]portUsage, 0, len(ports))
	for _, p := range ports {
		rows = append(rows, p)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Port < rows[j].Port })
	return map[string]any{"groups": groups, "ports": rows, "total": total, "since": b.Since, "server": serverTraffic()}
}

func (n *node) forwardedPorts() map[int]string {
	n.mu.Lock()
	defer n.mu.Unlock()
	result := map[int]string{}
	add := func(group forwards) {
		for k := range group {
			p, _ := strconv.Atoi(k.port)
			if result[p] != "" && result[p] != k.network {
				result[p] = "both"
			} else {
				result[p] = k.network
			}
		}
	}
	for _, g := range n.forwards {
		add(g)
	}
	for _, t := range n.tlsLinks {
		add(t.ports)
	}
	if n.sshForward != nil {
		n.sshForward.mu.Lock()
		add(n.sshForward.ports)
		n.sshForward.mu.Unlock()
	}
	return result
}

func (b *usageBook) subscription(key string) (customer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, g := range b.Groups {
		if g.Token == key {
			g.Token = ""
			return g, true
		}
	}
	return customer{}, false
}

var subscriptionPage = template.Must(template.New("subscription").Parse(`<!doctype html>
<html dir="rtl" lang="fa"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="30"><title>گزارش مصرف</title>
<link rel="stylesheet" href="/app.css"></head><body>
<main class="wrap customerPage"><section class="card">
<small>گزارش مصرف ترافیک</small><h1>{{.Name}}</h1>
<div class="summary"><div><small>مصرف‌شده</small><strong>{{.Used}}</strong></div>
<div><small>باقی‌مانده</small><strong>{{.Left}}</strong></div></div>
{{if .Limited}}<progress value="{{.Value}}" max="{{.Max}}"></progress>
<p>سقف ترافیک {{.Limit}} · {{if .Ended}}سهمیه تمام شده{{else}}فعال{{end}}</p>{{else}}<p>ترافیک نامحدود</p>{{end}}
<p>پورت‌ها <bdi dir="ltr">{{.Ports}}</bdi></p>
<small>جمع ارسال و دریافت · به‌روزرسانی خودکار هر ۳۰ ثانیه</small>
</section></main></body></html>`))

func formatVolume(n int64) string {
	v := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB", "PB"} {
		if v < 1000 || u == "PB" {
			return strconv.FormatFloat(v, 'f', 2, 64) + " " + u
		}
		v /= 1000
	}
	return ""
}

func (n *node) serveSubscription(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/sub/")
	asJSON := strings.HasSuffix(key, "/data")
	key = strings.TrimSuffix(key, "/data")
	g, ok := n.usage.subscription(key)
	if !ok || r.Method != "GET" || len(key) != 43 {
		http.NotFound(w, r)
		return
	}
	left := max(g.Limit-g.Used, 0)
	if asJSON {
		data := map[string]any{"name": g.Name, "used": g.Used, "limit": g.Limit, "ports": g.Ports, "unlimited": g.Limit == 0}
		if g.Limit > 0 {
			data["remaining"] = left
		}
		respond(w, 200, data)
		return
	}
	ports := make([]string, len(g.Ports))
	for i, p := range g.Ports {
		ports[i] = strconv.Itoa(p)
	}
	remaining := formatVolume(left)
	if g.Limit == 0 {
		remaining = "نامحدود"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	subscriptionPage.Execute(w, map[string]any{"Name": g.Name, "Ports": strings.Join(ports, ", "), "Used": formatVolume(g.Used), "Left": remaining, "Limited": g.Limit > 0, "Ended": g.Limit > 0 && left == 0, "Limit": formatVolume(g.Limit), "Max": g.Limit, "Value": min(g.Used, g.Limit)})
}
