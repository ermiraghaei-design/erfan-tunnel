package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"net/http"
	"path/filepath"
	"time"
)

type panelCredentials struct {
	user       string
	salt, hash []byte
}

type passwordChange struct {
	Current string `json:"current"`
	New     string `json:"new"`
	Confirm string `json:"confirm"`
}

var credentialsChanged = errors.New("panel credentials changed on disk")

func (c panelCredentials) saveReplacement(path string, replacement panelCredentials) error {
	var stored config
	if err := readJSON(path, &stored); err != nil {
		return err
	}
	if stored.User != c.user || !bytes.Equal(stored.Salt, c.salt) || !bytes.Equal(stored.Hash, c.hash) {
		return credentialsChanged
	}
	stored.Salt = replacement.salt
	stored.Hash = replacement.hash
	return writeJSON(path, stored)
}

func (a *authState) changePassword(w http.ResponseWriter, r *http.Request, n *node, session string) {
	var body passwordChange
	if !decode(w, r, &body) {
		return
	}
	if !validPanelPassword([]byte(body.New)) {
		fail(w, 400, "رمز جدید باید حداقل ۱۲ نویسه و حداکثر ۲۵۶ بایت باشد.")
		return
	}
	if body.New != body.Confirm {
		fail(w, 400, "رمز جدید و تکرار آن یکسان نیستند.")
		return
	}
	ip, ok := a.beginAttempt(w, r)
	if !ok {
		return
	}
	defer func() { <-a.slots }()

	// Serialize password changes with logins so an old password cannot produce
	// a fresh session after the change has committed.
	a.credentialMu.Lock()
	defer a.credentialMu.Unlock()
	current := a.credentials
	if subtle.ConstantTimeCompare(passwordHash(body.Current, current.salt), current.hash) != 1 {
		fail(w, 400, "رمز فعلی پنل اشتباه است.")
		return
	}
	if body.Current == body.New {
		fail(w, 400, "رمز جدید باید با رمز فعلی متفاوت باشد.")
		return
	}
	replacement := panelCredentials{user: current.user, salt: random(16)}
	replacement.hash = passwordHash(body.New, replacement.salt)

	a.mu.Lock()
	if !a.sessions[session].After(time.Now()) {
		a.mu.Unlock()
		fail(w, 401, "وارد حساب شوید.")
		return
	}
	err := current.saveReplacement(filepath.Join(n.dir, filepath.Base(configFile)), replacement)
	if err == nil {
		a.credentials = replacement
		clear(a.sessions)
		delete(a.failures, ip)
	}
	a.mu.Unlock()
	if errors.Is(err, credentialsChanged) {
		fail(w, 409, "تنظیمات رمز پنل در سرور تغییر کرده است. دوباره وارد شوید.")
		return
	}
	if err != nil {
		fail(w, 500, "ذخیرهٔ رمز جدید انجام نشد.")
		return
	}

	n.logout("")
	http.SetCookie(w, panelCookie("", -1))
	respond(w, 200, struct{}{})
}
