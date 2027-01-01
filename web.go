package main

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

//go:embed ui/*
var assets embed.FS

type authState struct {
	mu           sync.Mutex
	credentialMu sync.RWMutex
	credentials  panelCredentials
	sessions     map[string]time.Time
	failures     map[string][]time.Time
	slots        chan struct{}
}

const cookieName = "__Host-erfan"

func (a *authState) allow(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, attempts := range a.failures {
		if now.Sub(attempts[len(attempts)-1]) >= time.Minute {
			delete(a.failures, k)
		}
	}
	if len(a.failures) >= 4096 {
		return false
	}
	attempts := a.failures[ip]
	for len(attempts) > 0 && now.Sub(attempts[0]) >= time.Minute {
		attempts = attempts[1:]
	}
	if len(attempts) >= 5 {
		return false
	}
	a.failures[ip] = append(attempts, now)
	return true
}
func panelCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: value, MaxAge: maxAge, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func (a *authState) session(w http.ResponseWriter, r *http.Request, action string) bool {
	existing, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.sessions[existing.Value].After(time.Now()) {
		return false
	}
	if action == "logout" {
		delete(a.sessions, existing.Value)
		http.SetCookie(w, panelCookie("", -1))
	}
	return true
}

func (a *authState) startSession(w http.ResponseWriter, ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for id, expires := range a.sessions {
		if !expires.After(now) {
			delete(a.sessions, id)
		}
	}
	if len(a.sessions) >= 64 {
		for id := range a.sessions {
			delete(a.sessions, id)
			break
		}
	}
	delete(a.failures, ip)
	cookie := panelCookie(token(32), 8*3600)
	a.sessions[cookie.Value] = now.Add(8 * time.Hour)
	http.SetCookie(w, cookie)
}
func respond(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, message string) {
	respond(w, code, map[string]string{"error": message})
}
func decode(w http.ResponseWriter, r *http.Request, dest any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(dest) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, 400, "درخواست معتبر نیست.")
		return false
	}
	return true
}
func (a *authState) beginAttempt(w http.ResponseWriter, r *http.Request) (string, bool) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !a.allow(ip) {
		fail(w, 429, "یک دقیقه دیگر دوباره تلاش کنید.")
		return "", false
	}
	select {
	case a.slots <- struct{}{}:
		return ip, true
	default:
		fail(w, 429, "چند لحظه دیگر تلاش کنید.")
		return "", false
	}
}

func (a *authState) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		User     string
		Password string
	}
	if !decode(w, r, &body) {
		return
	}
	ip, ok := a.beginAttempt(w, r)
	if !ok {
		return
	}
	defer func() { <-a.slots }()
	a.credentialMu.RLock()
	defer a.credentialMu.RUnlock()
	c := a.credentials
	if subtle.ConstantTimeCompare(passwordHash(body.Password, c.salt), c.hash) != 1 || body.User != c.user {
		fail(w, 401, "نام کاربری یا رمز اشتباه است.")
		return
	}
	a.startSession(w, ip)
	respond(w, 200, struct{}{})
}
func newHandler(n *node) http.Handler {
	a := &authState{
		credentials: panelCredentials{user: n.c.User, salt: n.c.Salt, hash: n.c.Hash},
		sessions:    map[string]time.Time{}, failures: map[string][]time.Time{}, slots: make(chan struct{}, 2),
	}
	files, _ := fs.Sub(assets, "ui")
	static := http.FileServer(http.FS(files))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		if strings.HasPrefix(r.URL.Path, "/sub/") {
			n.serveSubscription(w, r)
			return
		}
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'")
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			static.ServeHTTP(w, r)
			return
		}
		op := strings.TrimPrefix(r.URL.Path, "/api/")
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Method != "POST" || media != "application/json" || r.Header.Get("X-Erfan") != "1" || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "https://"+r.Host) {
			fail(w, 403, "درخواست مجاز نیست.")
			return
		}
		if op == "login" {
			a.login(w, r)
			return
		}
		if !a.session(w, r, op) {
			fail(w, 401, "وارد حساب شوید.")
			return
		}
		cookie, _ := r.Cookie(cookieName)
		session := cookie.Value
		mutationError := func(err error) {
			if errors.Is(err, needLogin) {
				respond(w, 409, map[string]any{"error": err.Error(), "needLogin": true})
				return
			}
			fail(w, 400, err.Error())
		}
		switch op {
		case "https-status", "https-configure", "https-retry":
			if n.https == nil {
				fail(w, 400, "تنظیم گواهی برای این سرویس در دسترس نیست.")
				return
			}
			if op == "https-configure" {
				var body struct {
					Domain                 *string
					Method, Zone, ArvanKey string
					Wildcard               bool
				}
				if !decode(w, r, &body) {
					return
				}
				if body.Domain == nil {
					fail(w, 400, "دامنه را وارد یا پاک کنید.")
					return
				}
				if err := n.https.configure(httpsSettings{
					Domain: *body.Domain, Method: body.Method, Zone: body.Zone, ArvanKey: body.ArvanKey, Wildcard: body.Wildcard,
				}); err != nil {
					fail(w, 400, err.Error())
					return
				}
			}
			if op == "https-retry" {
				if err := n.https.retryIssue(); err != nil {
					fail(w, 400, err.Error())
					return
				}
			}
			respond(w, 200, n.https.snapshot())
		case "password-change":
			a.changePassword(w, r, n, session)
		case "logout":
			n.logout(session)
			respond(w, 200, struct{}{})
		case "state":
			respond(w, 200, map[string]any{"role": n.c.Role, "ip": n.c.IP, "port": n.c.Port, "version": version, "servers": n.catalog(session), "links": n.snapshot()})
		case "traffic":
			respond(w, 200, n.trafficSnapshot())
		case "group-save", "group-remove":
			var body groupInput
			if !decode(w, r, &body) {
				return
			}
			allowed := map[int]bool{}
			for p := range n.forwardedPorts() {
				allowed[p] = true
			}
			if err := n.usage.saveGroup(body, op == "group-remove", allowed); err != nil {
				mutationError(err)
				return
			}
			respond(w, 200, n.trafficSnapshot())
		case "compare", "test-status", "test-cancel":
			n.testHandler(w, r, op, session)
		case "ports", "ssh-forward-enabled", "tls-forward-enabled", "local-enabled", "fingerprint", "server-save", "server-remove", "ssh-remember", "ssh-forget", "tunnels":
			select {
			case n.pending <- struct{}{}:
				defer func() { <-n.pending }()
			default:
				fail(w, 409, "درخواست دیگری در جریان است.")
				return
			}
			switch op {
			case "ports":
				var body struct {
					ID       string
					Name     *string
					Ports    *string
					Protocol string
					Password string
				}
				if !decode(w, r, &body) {
					return
				}
				if body.Ports == nil || !validID.MatchString(body.ID) {
					fail(w, 400, "شناسه یا فهرست پورت‌ها معتبر نیست.")
					return
				}
				in := target{Password: body.Password, forwardSpec: forwardSpec{Ports: *body.Ports, Protocol: body.Protocol}}
				if body.Name != nil {
					in.Name = strings.TrimSpace(*body.Name)
					if in.Name == "" || len(in.Name) > 128 {
						fail(w, 400, "نام تونل معتبر نیست.")
						return
					}
				}
				var err error
				if n.sshForward != nil && body.ID == n.sshForward.id {
					err = n.sshForward.edit(in.forwardSpec, in.Name, n.c.Port)
				} else {
					err = n.editPorts(body.ID, in, session)
				}
				if err != nil {
					mutationError(err)
					return
				}
				respond(w, 200, struct{}{})
			case "ssh-forward-enabled":
				var body struct {
					ID      string
					Enabled *bool
				}
				if !decode(w, r, &body) {
					return
				}
				if n.sshForward == nil || body.ID != n.sshForward.id || body.Enabled == nil {
					fail(w, 400, "شناسه یا وضعیت تونل SSH معتبر نیست.")
					return
				}
				if err := n.sshForward.setEnabled(*body.Enabled, n.c.Port); err != nil {
					mutationError(err)
					return
				}
				respond(w, 200, struct{}{})
			case "tls-forward-enabled", "local-enabled":
				var body struct {
					ID      string
					Enabled *bool
				}
				if !decode(w, r, &body) {
					return
				}
				if !validID.MatchString(body.ID) || body.Enabled == nil {
					fail(w, 400, "شناسه یا وضعیت تونل TLS معتبر نیست.")
					return
				}
				change := n.setTLSEnabled
				if op == "local-enabled" {
					change = n.setLocalEnabled
				}
				if err := change(body.ID, *body.Enabled); err != nil {
					mutationError(err)
					return
				}
				respond(w, 200, struct{}{})
			case "ssh-remember", "ssh-forget":
				var body sshCredentialInput
				if !decode(w, r, &body) {
					return
				}
				var err error
				if op == "ssh-remember" {
					err = n.rememberSSH(body.ID, body.Password)
				} else {
					err = n.forgetSSH(body.ID)
				}
				if err != nil {
					mutationError(err)
					return
				}
				respond(w, 200, struct{}{})
			case "server-remove":
				var body struct{ ID string }
				if !decode(w, r, &body) {
					return
				}
				if err := n.removeServer(body.ID); err != nil {
					mutationError(err)
					return
				}
				respond(w, 200, struct{}{})
			case "tunnels":
				var in tunnelInput
				if !decode(w, r, &in) {
					return
				}
				id, err := n.createTunnel(in, session)
				if err != nil {
					mutationError(err)
					return
				}
				respond(w, 200, map[string]string{"id": id})
			case "fingerprint", "server-save":
				var in serverInput
				if !decode(w, r, &in) {
					return
				}
				if op == "fingerprint" {
					peer := in.record().target("")
					if err := peer.validate(n.c, false); err != nil {
						mutationError(err)
						return
					}
					_, fp, err := connect(peer, true)
					if err != nil {
						mutationError(err)
						return
					}
					respond(w, 200, map[string]string{"fingerprint": fp})
					return
				}
				id, err := n.register(r.Context(), in, session)
				if err != nil {
					mutationError(err)
					return
				}
				respond(w, 200, map[string]string{"id": id})
			}
		case "test", "remove":
			var body struct{ ID string }
			if !decode(w, r, &body) {
				return
			}
			if !validID.MatchString(body.ID) {
				fail(w, 400, "شناسه اشتباه است.")
				return
			}
			select {
			case n.measuring <- struct{}{}:
				defer func() { <-n.measuring }()
			default:
				fail(w, 409, "آزمایش در جریان است.")
				return
			}
			if op == "remove" {
				if err := n.remove(body.ID); err != nil {
					fail(w, 400, err.Error())
					return
				}
				respond(w, 200, struct{}{})
				return
			}
			n.mu.Lock()
			s, ok := n.links[body.ID]
			active := n.probes[body.ID] != nil
			t := n.tlsLinks[body.ID]
			tlsEnabled := t != nil && t.config.Enabled && n.c.Role == "iran"
			n.mu.Unlock()
			if tlsEnabled {
				ms, err := t.check(r.Context())
				if err != nil {
					fail(w, 400, "پاسخ تونل از سرور مقصد دریافت نشد.")
					return
				}
				respond(w, 200, map[string]float64{"tlsMs": ms})
				return
			}
			if !ok || !active {
				fail(w, 400, "تونل فعال نیست.")
				return
			}
			m, err := measure(s.ips(n.c.Role))
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			respond(w, 200, m)
		default:
			fail(w, 404, "درخواست پیدا نشد.")
		}
	})
}
