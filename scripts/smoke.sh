#!/usr/bin/env bash
# For disposable GitHub runners only.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && ! -e /etc/erfan-tunnel && ! -e /usr/local/bin/erfan-tunnel ]] || exit 1
go test -c -o dist/check .
sudo python3 scripts/panel_smoke.py
if sudo ./dist/erfan-tunnel-linux-amd64 upgrade-peer; then
  echo "A peer-only upgrade must never replace a panel" >&2
  exit 1
fi
sudo ./dist/erfan-tunnel-linux-amd64 setup-peer abroad
sudo ip netns add et-test
sudo ip netns attach et-abroad "$$"
sudo ip link add et-host type veth peer name et-peer netns et-test
sudo ip addr add 192.0.2.1/30 dev et-host
sudo ip -6 addr add 2001:db8::1/64 dev et-host nodad
sudo ip link set et-host up
sudo ip -n et-test link set lo up
sudo ip -n et-test addr add 192.0.2.2/30 dev et-peer
sudo ip -n et-test -6 addr add 2001:db8::2/64 dev et-peer nodad
sudo ip -n et-test link set et-peer up
sudo ip netns exec et-test env ERFAN_NETNS_TEST=yes ./dist/check -test.v -test.run '^TestKernelPair$' -test.timeout 90s
sudo ip netns exec et-test env ERFAN_NETNS_TEST=yes ./dist/check -test.v -test.run '^TestLocalPair$' -test.timeout 90s
sudo ip netns exec et-test env ERFAN_NETNS_TEST=yes ./dist/check -test.v -test.run '^Test(Packet|ReverseWire)Benchmark$' -test.timeout 90s
sudo systemctl stop erfan-tunnel
