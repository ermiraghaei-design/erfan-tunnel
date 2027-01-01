package main

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sync"
	"time"
)

var testKinds = []string{ipip, sit, nestedIP, gre, gre6, directWG, reverseWG, rawTCP, tlsIPv4, tlsIPv6, httpConnect, httpsConnect, ws, wss, sshDirect, sshReverse, tlsReverse}

type resultRow struct {
	Kind    string  `json:"kind"`
	Status  string  `json:"status"`
	Reason  string  `json:"reason,omitempty"`
	Score   int     `json:"score"`
	Success int     `json:"success"`
	RTT     float64 `json:"rtt"`
	Mbps    float64 `json:"mbps"`
}

type report struct {
	Server  string      `json:"server"`
	Started int64       `json:"started"`
	Running bool        `json:"running"`
	Rows    []resultRow `json:"rows"`
}
type testState struct {
	mu     sync.Mutex
	report report
	cancel context.CancelFunc
}

func (t *testState) snapshot() report {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.report
	out.Rows = append([]resultRow(nil), out.Rows...)
	return out
}
func (t *testState) set(i int, row resultRow) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.report.Rows[i] = row
}

func (n *node) testHandler(w http.ResponseWriter, r *http.Request, op, session string) {
	t := &n.tests
	if op == "test-status" {
		respond(w, 200, t.snapshot())
		return
	}
	if op == "test-cancel" {
		t.mu.Lock()
		if t.cancel != nil {
			t.cancel()
		}
		t.mu.Unlock()
		respond(w, 200, t.snapshot())
		return
	}
	var in struct {
		ServerID string `json:"serverId"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	if n.c.Role != "iran" {
		fail(w, 400, "سنجش از پنل ایران اجرا می‌شود.")
		return
	}
	peer, err := n.server(in.ServerID)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	t.mu.Lock()
	if t.report.Running {
		t.mu.Unlock()
		fail(w, 409, "آزمایش در جریان است.")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.cancel = cancel
	t.report = report{Server: peer.ID, Started: time.Now().Unix(), Running: true}
	for _, kind := range testKinds {
		t.report.Rows = append(t.report.Rows, resultRow{Kind: kind, Status: "waiting"})
	}
	t.mu.Unlock()
	go n.runTests(ctx, peer, session, in.Password)
	respond(w, 202, t.snapshot())
}

const sampleCount = 5

func (r *resultRow) finish() {
	if r.Success == 0 {
		r.Status = "failed"
		return
	}
	r.RTT /= float64(r.Success)
	r.Score = int(math.Round(60*float64(r.Success)/sampleCount + 25*math.Min(1, 100/r.RTT) + 15*math.Min(1, r.Mbps/10)))
	r.Status = "ok"
	if r.Success < sampleCount || r.Mbps == 0 {
		r.Status = "partial"
	}
}

func (n *node) runTests(ctx context.Context, s serverRecord, session, password string) {
	t := &n.tests
	defer func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.cancel()
		t.cancel = nil
		t.report.Running = false
		for i, r := range t.report.Rows {
			if r.Status == "waiting" || r.Status == "running" {
				t.report.Rows[i].Status = "cancelled"
			}
		}
	}()
	conn, err := n.serverConnection(s, session, password)
	if err != nil {
		for i, kind := range testKinds {
			t.set(i, resultRow{Kind: kind, Status: "failed", Reason: err.Error()})
		}
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	for i, kind := range testKinds {
		if ctx.Err() != nil {
			return
		}
		row := resultRow{Kind: kind, Status: "running"}
		t.set(i, row)
		l := link{Kind: kind, Host: s.Host, Source: n.c.IP}
		if (l.isLocal() || kind == tlsIPv4) && !publicIPv4(s.Host) || l.isLocal() && !publicIPv4(n.c.IP) || kind == tlsIPv6 && (!publicIPv6(s.Host) || !publicIPv6(n.c.IP)) {
			row.Status = "unavailable"
			row.Reason = "آدرس عمومی مناسب این روش در هر دو سمت لازم است."
			if kind == tlsIPv6 && !publicIPv6(n.c.IP) {
				row.Reason = "پنل ایران با آدرس عمومی IPv6 تنظیم نشده است."
			} else if kind == tlsIPv6 {
				row.Reason = "سرور مقابل با آدرس عمومی IPv6 ثبت نشده است."
			}
			t.set(i, row)
			continue
		}
		limit, done := context.WithTimeout(ctx, benchmarkMethodTimeout)
		err = runSample(limit, conn, s.prefix(), l, &row)
		done()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			row.Reason = "ارتباط آزمایشی برقرار نشد."
			if errors.Is(err, context.DeadlineExceeded) {
				row.Reason = "مهلت اتصال تمام شد."
			}
			if errors.Is(err, errUnsupported) {
				row.Reason = "نسخهٔ سرویس مقصد از آزمون پشتیبانی نمی‌کند."
			}
			if row.Success > 0 {
				row.Reason = "اندازه‌گیری سرعت کامل نشد."
			}
			var phase *benchmarkError
			if errors.As(err, &phase) {
				row.Reason = phase.Error()
			}
		}
		row.finish()
		t.set(i, row)
	}
}

func (n *node) reportJSON() string {
	data, _ := json.Marshal(n.tests.snapshot())
	return string(data)
}
