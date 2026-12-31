package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type target struct {
	forwardSpec
	Name        string `json:"name"`
	Host        string `json:"host"`
	SSHPort     int    `json:"sshPort"`
	User        string `json:"user"`
	Password    string `json:"password"`
	Fingerprint string `json:"fingerprint"`
	Port        int    `json:"port"`
	MTU         int    `json:"mtu"`
}

func (in target) validate(c config, login bool) error {
	if _, err := in.parse(c.Port); err != nil {
		return err
	}
	ip, _ := netip.ParseAddr(in.Host)
	local, _ := netip.ParseAddr(c.IP)
	if !validIP(in.Host) || ip == local || ip.IsPrivate() || in.SSHPort < 1 || in.SSHPort > 65535 || !userPattern.MatchString(in.User) {
		return errors.New("آدرس عمومی سرور مقابل، پورت SSH یا نام کاربری معتبر نیست.")
	}
	if login && (len(in.Password) == 0 || len(in.Password) > 1024 || len(in.Name) > 128 || !strings.HasPrefix(in.Fingerprint, "SHA256:") || in.Port < 1024 || in.Port > 65535 || in.MTU < 1280 || in.MTU > 1420) {
		return errors.New("رمز، اثر انگشت، پورت تونل یا MTU معتبر نیست.")
	}
	return nil
}

// The discovery connection stops at the server key, before authentication.
// Only the second connection has a password and it pins the confirmed key.
func connect(in target, discover bool) (*ssh.Client, string, error) {
	addr := net.JoinHostPort(in.Host, strconv.Itoa(in.SSHPort))
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return nil, "", errors.New("اتصال به SSH برقرار نشد. IP و پورت را بررسی کنید.")
	}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	fingerprint := ""
	stop := errors.New("host key read")
	mismatch := errors.New("اثر انگشت SSH تغییر کرده است. هویت سرور را دوباره بررسی کنید.")
	cfg := &ssh.ClientConfig{User: in.User, HostKeyCallback: func(_ string, _ net.Addr, pub ssh.PublicKey) error {
		fingerprint = ssh.FingerprintSHA256(pub)
		if discover {
			return stop
		}
		if fingerprint != in.Fingerprint {
			return mismatch
		}
		return nil
	}}
	if !discover {
		cfg.Auth = []ssh.AuthMethod{ssh.Password(in.Password)}
	}
	cc, ch, req, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		if discover && fingerprint != "" {
			return nil, fingerprint, nil
		}
		if errors.Is(err, mismatch) || fingerprint != "" && fingerprint != in.Fingerprint {
			return nil, "", mismatch
		}
		return nil, "", errors.New("ورود SSH ناموفق بود. نام کاربری، رمز و امکان ورود با رمز را بررسی کنید.")
	}
	conn.SetDeadline(time.Now().Add(165 * time.Second))
	return ssh.NewClient(cc, ch, req), fingerprint, nil
}

type limitedWriter struct{ bytes.Buffer }

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.Len()+len(p) > 4096 {
		return 0, errors.New("unexpected SSH output")
	}
	return w.Buffer.Write(p)
}
func runRemote(c *ssh.Client, cmd string, input io.Reader) (string, error) {
	session, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var output limitedWriter
	session.Stdout = &output
	session.Stdin = input
	err = session.Run(cmd)
	return strings.TrimSpace(output.String()), err
}

// For identical architectures relay the exact verified GitHub release from disk.
// For a different CPU fetch its pinned GitHub asset on the panel host first.
func artifact(ctx context.Context, c config, arch string) ([]byte, error) {
	want := c.Digests[arch]
	if !digestPattern.MatchString(want) {
		return nil, errors.New("missing release digest")
	}
	var data []byte
	var err error
	if arch == runtime.GOARCH {
		var path string
		path, err = os.Executable()
		if err == nil {
			data, err = os.ReadFile(path)
		}
	} else {
		url := "https://github.com/ermiraghaei-design/erfan-tunnel/releases/download/" + version + "/erfan-tunnel-linux-" + arch
		req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
		if e != nil {
			return nil, e
		}
		resp, e := (&http.Client{Timeout: 85 * time.Second}).Do(req)
		if e != nil {
			return nil, e
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, errors.New("GitHub release unavailable")
		}
		data, err = io.ReadAll(io.LimitReader(resp.Body, 48<<20))
	}
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != want {
		return nil, errors.New("checksum mismatch")
	}
	return data, nil
}
func deploy(ctx context.Context, conn *ssh.Client, c config, asRoot string) error {
	role := "iran"
	if c.Role == "iran" {
		role = "abroad"
	}
	out, err := runRemote(conn, asRoot+"sh -c 'test -d /run/systemd/system && test $(id -u) = 0 && uname -m'", nil)
	if err != nil {
		return errors.New("سرور باید لینوکس با systemd باشد. کاربر به دسترسی root یا sudo بدون رمز نیاز دارد.")
	}
	arch := map[string]string{"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[out]
	if arch == "" {
		return errors.New("معماری پردازنده پشتیبانی نمی‌شود.")
	}
	installed, _ := runRemote(conn, asRoot+"sh -c 'if test -x "+binary+"; then "+binary+" version; else echo new; fi'", nil)
	switch installed {
	case version:
		_, err = runRemote(conn, asRoot+binary+" setup-peer "+role, nil)
	case "new":
		program, e := artifact(ctx, c, arch)
		if e != nil {
			return errors.New("دریافت یا تأیید فایل انتشار گیت‌هاب انجام نشد.")
		}
		// Only constants, an enumerated role and a validated hex digest reach this shell.
		cmd := asRoot + `sh -ec 'umask 077
mkdir -p /usr/local/bin
f=$(mktemp /usr/local/bin/.erfan-peer.XXXXXXXX)
trap "rm -f -- $f" EXIT
cat > "$f"
echo "` + c.Digests[arch] + `  $f" | sha256sum -c --status
chmod 700 "$f"
"$f" setup-peer ` + role + `'`
		_, err = runRemote(conn, cmd, bytes.NewReader(program))
	default:
		return errors.New("نسخهٔ دو سرور یکسان نیست. نصب‌کننده را روی هر دو اجرا کنید.")
	}
	if err != nil {
		return errors.New("راه‌اندازی سرویس مقابل ناموفق بود. نقش سرور و گزارش systemd را بررسی کنید.")
	}
	return nil
}
func (n *node) provision(ctx context.Context, in target) (string, error) {
	l, err := n.plan(in)
	if err != nil {
		return "", err
	}
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", err
	}
	conn, _, err := connect(in, false)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	prefix := ""
	if in.User != "root" {
		prefix = "sudo -n "
	}
	if err = deploy(ctx, conn, n.c, prefix); err != nil {
		return "", err
	}
	remote := l
	remote.Name = n.c.IP
	remote.Host = n.c.IP
	remote.PeerKey = priv.PublicKey().String()
	data, _ := json.Marshal(request{Action: "add", Link: remote})
	key, err := runRemote(conn, prefix+binary+" enroll", bytes.NewReader(data))
	if err != nil {
		if strings.HasPrefix(key, "ET_ERROR ") {
			return "", errors.New(strings.TrimPrefix(key, "ET_ERROR "))
		}
		return "", fmt.Errorf("تنظیم سمت مقابل انجام نشد. پورت UDP و پشتیبانی WireGuard را بررسی کنید. شناسه برای بررسی مقصد %s", l.ID)
	}
	l.PeerKey = key
	if err = n.add(storedLink{l, priv.String()}); err != nil {
		if _, e := runRemote(conn, prefix+binary+" remove "+l.ID, nil); e != nil {
			return "", fmt.Errorf("%w — شناسه برای پاک‌سازی سمت مقابل %s", err, l.ID)
		}
		return "", err
	}
	return l.ID, nil
}

// Only Iran listens on the requested ports. An abroad panel needs a fresh,
// host-key-pinned SSH login for each edit and keeps the last submitted list.
func (n *node) editPorts(id string, in target) error {
	if _, err := in.parse(n.c.Port); err != nil {
		return err
	}
	n.mu.Lock()
	s, ok := n.links[id]
	n.mu.Unlock()
	if !ok {
		return errors.New("تونل پیدا نشد.")
	}
	if n.c.Role == "iran" {
		return n.updatePorts(id, s.PeerKey, in.forwardSpec)
	}
	if in.Host != s.Host {
		return errors.New("آدرس سرور با تونل مطابقت ندارد.")
	}
	in.MTU, in.Port = s.MTU, s.Port
	if err := in.validate(n.c, true); err != nil {
		return err
	}
	key, err := wgtypes.ParseKey(s.PrivateKey)
	if err != nil {
		return errors.New("کلید تونل در دسترس نیست.")
	}
	conn, _, err := connect(in, false)
	if err != nil {
		return err
	}
	defer conn.Close()
	prefix := ""
	if in.User != "root" {
		prefix = "sudo -n "
	}
	if remoteVersion, err := runRemote(conn, prefix+binary+" version", nil); err != nil || remoteVersion != version {
		return errors.New("نسخهٔ برنامهٔ ایران و دسترسی root یا sudo بدون رمز را بررسی کنید.")
	}
	req := request{Action: "ports", Link: link{ID: id, PeerKey: key.PublicKey().String(), forwardSpec: in.forwardSpec}}
	data, _ := json.Marshal(req)
	out, err := runRemote(conn, prefix+binary+" enroll", bytes.NewReader(data))
	if err != nil {
		if strings.HasPrefix(out, "ET_ERROR ") {
			return errors.New(strings.TrimPrefix(out, "ET_ERROR "))
		}
		return errors.New("ذخیرهٔ پورت‌ها روی سرور ایران تأیید نشد.")
	}
	if err := n.updatePorts(id, s.PeerKey, in.forwardSpec); err != nil {
		return fmt.Errorf("تغییر در ایران اعمال شد اما ذخیرهٔ فهرست پنل ناموفق بود (%w)", err)
	}
	return nil
}
