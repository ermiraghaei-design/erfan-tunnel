package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPanelPasswordChange(t *testing.T) {
	old := token(18)
	next := token(18)
	c := config{
		Role: "iran", Port: 14563, IP: "192.0.2.1", User: "admin", Salt: random(16),
		Cert: []byte("certificate fixture"), Key: []byte("key fixture"), Digests: map[string]string{"amd64": "fixture"},
	}
	c.Hash = passwordHash(old, c.Salt)
	n := newNode(c)
	n.dir = t.TempDir()
	path := filepath.Join(n.dir, filepath.Base(configFile))
	if err := writeJSON(path, c); err != nil {
		t.Fatal(err)
	}
	handler := newHandler(n)
	post := func(op string, data any, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
		payload, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "https://panel.example/api/"+op, bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Erfan", "1")
		r.Header.Set("Origin", origin)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	login := func(secret string) *httptest.ResponseRecorder {
		return post("login", map[string]string{"user": c.User, "password": secret}, nil, "https://panel.example")
	}
	first, second := login(old), login(old)
	if first.Code != 200 || second.Code != 200 {
		t.Fatal("fixture login failed")
	}
	cookie, other := first.Result().Cookies()[0], second.Result().Cookies()[0]
	req := passwordChange{Current: old, New: next, Confirm: next}

	if w := post("password-change", req, nil, ""); w.Code != 401 {
		t.Fatalf("unauthenticated password change returned %d", w.Code)
	}
	if w := post("password-change", req, cookie, "https://other.example"); w.Code != 403 {
		t.Fatalf("cross-origin password change returned %d", w.Code)
	}
	for _, invalid := range []passwordChange{
		{Current: "incorrect", New: next, Confirm: next},
		{Current: old, New: next, Confirm: old},
		{Current: old, New: "short", Confirm: "short"},
		{Current: old, New: old, Confirm: old},
	} {
		if w := post("password-change", invalid, cookie, ""); w.Code != 400 {
			t.Fatalf("invalid password change returned %d", w.Code)
		}
	}
	backup := path + ".fixture"
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if w := post("password-change", req, cookie, ""); w.Code != 500 {
		t.Fatalf("unavailable config returned %d", w.Code)
	}
	if post("state", nil, cookie, "").Code != 200 || login(old).Code != 200 {
		t.Fatal("an unsuccessful change modified the authentication state")
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	w := post("password-change", req, cookie, "https://panel.example")
	if w.Code != 200 || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatalf("password rotation returned %d or did not expire the session cookie", w.Code)
	}
	if bytes.Contains(w.Body.Bytes(), []byte(next)) {
		t.Fatal("password returned in response")
	}
	for _, stale := range []*http.Cookie{cookie, other} {
		if post("state", nil, stale, "").Code != 401 {
			t.Fatal("old session remained valid")
		}
	}
	if login(old).Code != 401 || login(next).Code != 200 {
		t.Fatal("credential was not replaced in the live handler")
	}

	var disk config
	if err := readJSON(path, &disk); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(disk.Salt, c.Salt) {
		t.Fatal("replacement reused the old salt")
	}
	handler = newHandler(newNode(disk))
	if login(next).Code != 200 {
		t.Fatal("replacement did not survive reloading config")
	}
	disk.Salt, disk.Hash = c.Salt, c.Hash
	if !reflect.DeepEqual(disk, c) {
		t.Fatal("password change modified other panel configuration")
	}
}

func TestCompatiblePeerVersion(t *testing.T) {
	for _, installed := range []string{"v0.6.2", "v0.6.5", version, "v0.5.2", legacyPeer} {
		if !compatiblePeerVersion(installed) {
			t.Errorf("rejected supported peer version %q", installed)
		}
	}
	for _, installed := range []string{"", "v0.6.invalid", "v0.6.2-debug", "v3.0.0"} {
		if compatiblePeerVersion(installed) {
			t.Errorf("accepted unexpected peer version %q", installed)
		}
	}
}
