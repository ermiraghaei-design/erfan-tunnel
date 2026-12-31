package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Keep the encrypted credential out of every HTTP response. Only the disk
// representation contains it, alongside the identity it was verified against.
type storedServer struct {
	serverRecord
	Secret []byte `json:"sshSecret,omitempty"`
}

type sshCredentialInput struct {
	ID       string `json:"id"`
	Password string `json:"password,omitempty"`
}

func (n *node) credentialCipher(create bool) (cipher.AEAD, error) {
	path := filepath.Join(n.dir, "ssh-credentials.key")
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := saveFile(path, key, 0600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("invalid SSH credential key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (s serverRecord) identity() []byte {
	data, _ := json.Marshal([]any{s.ID, s.Host, s.User, s.SSHPort, s.Fingerprint})
	return data
}

func (n *node) encryptPassword(s serverRecord, password string) ([]byte, error) {
	aead, err := n.credentialCipher(true)
	if err != nil {
		return nil, errors.New("ذخیرهٔ رمز SSH روی پنل انجام نشد.")
	}
	return aead.Seal(nil, nil, []byte(password), s.identity()), nil
}

func (n *node) savedPassword(s serverRecord) (string, error) {
	if len(s.secret) == 0 {
		return "", needLogin
	}
	aead, err := n.credentialCipher(false)
	if err != nil {
		return "", needLogin
	}
	raw, err := aead.Open(nil, nil, s.secret, s.identity())
	if err != nil {
		return "", needLogin
	}
	defer clear(raw)
	return string(raw), nil
}

// For an existing server, verify a new password against the pinned key
// without deploying software or changing any tunnel on either host.
func (n *node) rememberSSH(id, password string) error {
	s, err := n.server(id)
	if err != nil {
		return err
	}
	in := s.target(password)
	if err := in.validate(n.c, true); err != nil {
		return err
	}
	conn, _, err := connect(in, false)
	if err != nil {
		return err
	}
	conn.Close()
	s.secret, err = n.encryptPassword(s, password)
	if err != nil {
		return err
	}
	return n.saveServer(s, "", nil)
}

func (n *node) forgetSSH(id string) error {
	s, err := n.server(id)
	if err != nil {
		return err
	}
	s.secret = nil
	return n.saveServer(s, "", nil)
}
