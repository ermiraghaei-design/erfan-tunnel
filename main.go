package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

const (
	version       = "v0.6.10"
	legacyPeer    = "v0.3.0"
	binary        = "/usr/local/bin/erfan-tunnel"
	state         = "/etc/erfan-tunnel"
	configFile    = state + "/config.json"
	controlSocket = "/run/erfan-tunnel/control.sock"
	unit          = "erfan-tunnel.service"
)

var digestPattern = regexp.MustCompile("^[0-9a-f]{64}$")
var userPattern = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$")

//go:embed erfan-tunnel.service
var serviceFile []byte

type config struct {
	Role       string
	IP         string
	Port       int
	User       string
	Salt, Hash []byte
	Cert, Key  []byte
	Digests    map[string]string
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
func token(n int) string { return base64.RawURLEncoding.EncodeToString(random(n)) }
func passwordHash(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 32*1024, 2, 32)
}
func validPanelPassword(password []byte) bool {
	return len(password) <= 256 && utf8.Valid(password) && utf8.RuneCount(bytes.TrimSpace(password)) >= 12
}
func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}
func saveFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func writeJSON(path string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return saveFile(path, b, 0600)
}
func validIP(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == "" && !a.Is4In6() && a.IsGlobalUnicast()
}
func detectIP() string {
	fields := strings.Fields(os.Getenv("SSH_CONNECTION"))
	if len(fields) == 4 && validIP(fields[2]) {
		return fields[2]
	}
	addrs, _ := net.InterfaceAddrs()
	fallback := ""
	for _, v := range addrs {
		a, err := netip.ParsePrefix(v.String())
		if err != nil || !validIP(a.Addr().String()) {
			continue
		}
		if !a.Addr().IsPrivate() && a.Addr().Is4() {
			return a.Addr().String()
		}
		if fallback == "" || !a.Addr().IsPrivate() {
			fallback = a.Addr().String()
		}
	}
	return fallback
}

func (c *config) certificate() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(random(16)),
		Subject:      pkix.Name{CommonName: "Erfan Tunnel"},
		IPAddresses:  []net.IP{net.ParseIP(c.IP)},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	c.Cert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	c.Key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	return nil
}
func (c config) info() {
	fmt.Println("Erfan Tunnel", version, "·", c.Role)
	if c.Port == 0 {
		fmt.Println("Peer only (no web panel)")
		return
	}
	cert, _ := pem.Decode(c.Cert)
	if cert == nil {
		return
	}
	sum := sha256.Sum256(cert.Bytes)
	fmt.Printf("Panel: https://%s/\nUsername: %s\nTLS SHA256: %s\n", net.JoinHostPort(c.IP, strconv.Itoa(c.Port)), c.User, hex.EncodeToString(sum[:]))
	fmt.Println("Verify this TLS fingerprint in your browser before entering credentials.")
}
func ask(label, def string, valid func(string) bool) (string, error) {
	for {
		fmt.Printf("%s [%s]: ", label, def)
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			return "", err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			line = def
		}
		if valid(line) {
			return line, nil
		}
		fmt.Println("Invalid value. Please try again.")
	}
}
func (c *config) setPassword() (string, error) {
	for {
		fmt.Print("Panel password (12+ characters, Enter = generate): ")
		p, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return "", err
		}
		generated := ""
		if len(p) == 0 {
			generated = token(18)
			p = []byte(generated)
		} else {
			if !validPanelPassword(p) {
				fmt.Println("Use at least 12 characters and at most 256 bytes.")
				continue
			}
			fmt.Print("Confirm password: ")
			confirm, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err != nil {
				return "", err
			}
			if !bytes.Equal(p, confirm) {
				fmt.Println("Passwords do not match.")
				continue
			}
		}
		c.Salt = random(16)
		c.Hash = passwordHash(string(p), c.Salt)
		return generated, nil
	}
}
func (c *config) interactive() (string, error) {
	if c.Role == "" {
		role, err := ask("Server role: 1) Iran   2) Abroad", "1", func(v string) bool { return v == "1" || v == "2" })
		if err != nil {
			return "", err
		}
		c.Role = map[string]string{"1": "iran", "2": "abroad"}[role]
	} else {
		fmt.Println("Existing server role:", c.Role)
	}
	var err error
	if c.IP == "" {
		c.IP = detectIP()
	}
	c.IP, err = ask("Server IP (public IPv4 or IPv6)", c.IP, validIP)
	if err != nil {
		return "", err
	}
	if c.Port == 0 {
		c.Port = 14563
	}
	p, err := ask("HTTPS panel port", strconv.Itoa(c.Port), func(v string) bool { n, e := strconv.Atoi(v); return e == nil && n >= 1024 && n <= 65535 })
	if err != nil {
		return "", err
	}
	c.Port, _ = strconv.Atoi(p)
	if c.User == "" {
		c.User = "admin"
	}
	c.User, err = ask("Panel username", c.User, userPattern.MatchString)
	if err != nil {
		return "", err
	}
	generated, err := c.setPassword()
	if err != nil {
		return "", err
	}
	return generated, c.certificate()
}
func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
func setup(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("root required")
	}
	if err := os.MkdirAll(state, 0700); err != nil {
		return err
	}
	var c config
	err := readJSON(configFile, &c)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	generated := ""
	domain := ""
	if args[0] == "upgrade-peer" {
		if c.Port != 0 || (c.Role != "iran" && c.Role != "abroad") {
			return errors.New("upgrade-peer requires an installed peer without a panel")
		}
	} else if args[0] == "setup-peer" {
		if len(args) != 2 || (args[1] != "iran" && args[1] != "abroad") {
			return errors.New("invalid peer role")
		}
		if c.Role != "" {
			if c.Role != args[1] {
				return errors.New("role conflict")
			}
			return systemctl("start", unit)
		}
		c.Role = args[1]
	} else {
		if len(args) != 3 || !digestPattern.MatchString(args[1]) || !digestPattern.MatchString(args[2]) {
			return errors.New("use install.sh")
		}
		c.Digests = map[string]string{"amd64": args[1], "arm64": args[2]}
		if c.Port != 0 {
			fmt.Println("Panel already configured. Keeping credentials, role and links.")
		}
		if c.Port == 0 {
			generated, err = c.interactive()
			if err != nil {
				return err
			}
			input, err := ask("Panel domain for automatic HTTPS (optional)", "", func(value string) bool {
				_, err := panelDomain(value)
				return err == nil
			})
			if err != nil {
				return err
			}
			domain, _ = panelDomain(input)
			l, e := net.Listen("tcp", ":"+strconv.Itoa(c.Port))
			if e != nil {
				return e
			}
			l.Close()
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	program, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err = saveFile(binary, program, 0755); err != nil {
		return err
	}
	if err = saveFile("/etc/systemd/system/"+unit, serviceFile, 0644); err != nil {
		return err
	}
	if err = writeJSON(configFile, c); err != nil {
		return err
	}
	if domain != "" {
		if err = writeJSON(filepath.Join(state, httpsConfigName), httpsSettings{Domain: domain}); err != nil {
			return err
		}
		fmt.Println("Automatic HTTPS requested for", domain)
	}
	if generated != "" {
		fmt.Println("Generated password (save it now):", generated)
	}
	if err = systemctl("daemon-reload"); err != nil {
		return err
	}
	if err = systemctl("enable", unit); err != nil {
		return err
	}
	if err = systemctl("restart", unit); err != nil {
		return err
	}
	if _, err = control([]byte("{}")); err != nil {
		return err
	}
	c.info()
	return nil
}

func execute(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			fmt.Println(version)
			return nil
		case "benchmark-peer":
			return benchmarkPeer()
		case "setup", "setup-peer", "upgrade-peer":
			return setup(args)
		case "enroll", "remove":
			var payload []byte
			if args[0] == "enroll" {
				var err error
				payload, err = io.ReadAll(io.LimitReader(os.Stdin, 8192))
				if err != nil {
					return err
				}
			} else {
				if len(args) != 2 || !validID.MatchString(args[1]) {
					return errors.New("expected link ID")
				}
				payload, _ = json.Marshal(request{Action: "remove", Link: link{ID: args[1]}})
			}
			reply, err := control(payload)
			if err != nil {
				if args[0] == "enroll" {
					fmt.Println("ET_ERROR " + err.Error())
				}
				return err
			}
			fmt.Println(reply)
			return nil
		case "run", "info", "passwd", "renew":
			var c config
			if err := readJSON(configFile, &c); err != nil {
				return err
			}
			if args[0] == "run" {
				return serve(c)
			}
			if args[0] == "info" {
				c.info()
				return nil
			}
			if c.Port == 0 {
				return errors.New("no panel")
			}
			var err error
			var generated string
			if args[0] == "passwd" {
				generated, err = c.setPassword()
			} else {
				err = c.certificate()
			}
			if err != nil {
				return err
			}
			if err = writeJSON(configFile, c); err != nil {
				return err
			}
			if generated != "" {
				fmt.Println("Generated password:", generated)
			}
			c.info()
			return systemctl("restart", unit)
		}
	}
	return errors.New("usage: erfan-tunnel info | passwd | renew | remove ID | version")
}
func main() {
	if err := execute(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
