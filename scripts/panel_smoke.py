"""Check the release installer and HTTPS API on a fresh disposable Linux runner."""
import hashlib
import http.client
import json
import os
import pty
import re
import select
import ssl
import time
from pathlib import Path

assert not Path("/etc/erfan-tunnel").exists()
assert os.geteuid() == 0
# Supply the exact just-built release file in place of the network download.
script = r"""
curl() { cp dist/erfan-tunnel-linux-amd64 "${!#}"; }
export -f curl
cat dist/install.sh | bash
"""
pid, fd = pty.fork()
if pid == 0:
    os.execl("/bin/bash", "bash", "-ec", script)


def expect(pattern):
    data = b""
    while not re.search(pattern, data):
        if not select.select([fd], [], [], 20)[0]:
            raise TimeoutError(pattern)
        data += os.read(fd, 4096)
    return data


for prompt, value in [(b"Abroad.*: ", b"2"), (b"IPv6.*: ", b"192.0.2.1"),
                      (b"14563.*: ", b""), (b"admin.*: ", b""), (b"generate.*: ", b""),
                      (b"Panel domain.*: ", b"")]:
    expect(prompt)
    time.sleep(0.06)
    os.write(fd, value + b"\n")
output = expect(b"Verify this TLS fingerprint")
assert os.waitpid(pid, 0)[1] == 0
os.close(fd)
password = re.search(rb"save it now\): (\S+)", output)[1].decode()
expected = re.search(rb"TLS SHA256: (\w{64})", output)[1].decode()
assert len(password) == 24
assert password not in Path("/etc/erfan-tunnel/config.json").read_text()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
conn = http.client.HTTPSConnection("127.0.0.1", 14563, context=ctx, timeout=5)
conn.connect()
assert hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() == expected
conn.request("GET", "/")
page = conn.getresponse()
assert page.status == 200 and b"Erfan Tunnel" in page.read()
headers = {"Content-Type": "application/json", "X-Erfan": "1"}
conn.request("POST", "/api/login", json.dumps({"user":"admin", "password":password}), headers)
login = conn.getresponse()
assert login.status == 200
login.read()
headers["Cookie"] = login.getheader("Set-Cookie").split(";")[0]
conn.request("POST", "/api/state", "{}", headers)
info = json.load(conn.getresponse())
assert info["role"] == "abroad" and info["port"] == 14563 and info["links"] == []
print("Interactive install, certificate fingerprint, generated password and HTTPS login passed.")
