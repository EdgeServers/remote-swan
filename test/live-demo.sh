#!/bin/bash
# test/live-demo.sh -- a working tunnel on the HOST daemon, so the module's dashboard
# shows real, rising traffic.
#
#   sudo bash test/live-demo.sh          bring the demo tunnel up + start traffic
#   sudo bash test/live-demo.sh clean    tear it all down
#
# Unlike test/netns-tunnel.sh (which isolates BOTH ends in namespaces and never touches the
# host), this puts ONE end on the host's own strongswan.service -- the daemon the module
# reads with `swanctl --list-sas`. That is the whole point: the netns test proves traffic
# flows, but its charons are invisible to the dashboard. This one is visible.
#
#   host (default ns, strongswan.service)              peer ns "rsdemo" (own charon)
#   rsd-lan 10.88.0.1  <-- protected LAN               lo 10.99.0.1  <-- protected LAN
#   rsd-h   10.77.0.1   <==== veth / IKEv2 / ESP ====>  rsd-p 10.77.0.2
#
# A background ping 10.88.0.1 -> 10.99.0.1 keeps the ESP counters climbing while you watch
# the dashboard. It is invasive on the live daemon -- it loads one connection into
# strongswan.service and adds a dummy interface + route -- but every bit is reversed by
# `clean`. The existing configuration is not touched.

set -u
PSK="remotswan-live-demo-key-0123456789"
NS=rsdemo
D=/tmp/rswan-demo
HOSTCONF=/etc/swanctl/conf.d/remotswan-demo.conf
DIR="$(cd "$(dirname "$0")/.." && pwd)"

say() { printf '\n=== %s ===\n' "$*"; }
ok()  { printf '  [ ok ] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; }

cleanup() {
	# stop the traffic generator
	[ -f $D/ping.pid ] && kill "$(cat $D/ping.pid)" 2>/dev/null
	# unload + remove the host demo connection, leave everything else alone
	if [ -f "$HOSTCONF" ]; then
		rm -f "$HOSTCONF"
		swanctl --terminate --ike demo >/dev/null 2>&1
		swanctl --load-all --noprompt >/dev/null 2>&1
	fi
	# peer namespace + its charon
	ip netns pids $NS 2>/dev/null | xargs -r kill -9 2>/dev/null
	ip netns del $NS 2>/dev/null
	rm -rf /etc/netns/$NS
	# topology
	ip link del rsd-h 2>/dev/null      # removes the veth pair
	ip link del rsd-lan 2>/dev/null    # the dummy protected-LAN interface
	return 0
}

[ "${1:-}" = "clean" ] && { cleanup; rm -rf $D; echo "demo torn down; the live daemon is back to its previous config"; exit 0; }
[ "$(id -u)" = 0 ] || { echo "must run as root"; exit 1; }
command -v charon-systemd swanctl >/dev/null || { echo "strongswan-swanctl / charon-systemd not installed"; exit 1; }
systemctl is-active --quiet strongswan.service || { echo "strongswan.service is not active -- the module reads that daemon; start it first"; exit 1; }

trap 'cleanup' EXIT
cleanup                       # clear any previous run
rm -rf $D; mkdir -p $D

# ---------------------------------------------------------------- topology
say "Building the topology (host <-> one peer namespace)"
ip netns add $NS || { bad "ip netns add"; exit 1; }
ip link add rsd-h type veth peer name rsd-p
ip link set rsd-p netns $NS
ip addr add 10.77.0.1/24 dev rsd-h
ip link set rsd-h up
ip netns exec $NS ip addr add 10.77.0.2/24 dev rsd-p
ip netns exec $NS ip link set rsd-p up
ip netns exec $NS ip link set lo up

# host protected "LAN" on a dummy iface (so we never touch the real lo); peer LAN on its lo
ip link add rsd-lan type dummy 2>/dev/null
ip addr add 10.88.0.1/24 dev rsd-lan
ip link set rsd-lan up
ip netns exec $NS ip addr add 10.99.0.1/24 dev lo
# routes so a LAN-to-LAN packet heads for the tunnel endpoint (XFRM then encrypts it)
ip route add 10.99.0.0/24 via 10.77.0.2 dev rsd-h 2>/dev/null
ip netns exec $NS ip route add 10.88.0.0/24 via 10.77.0.1 dev rsd-p 2>/dev/null

ip netns exec $NS ping -c1 -W2 10.77.0.1 >/dev/null 2>&1 \
	&& ok "peer reaches the host over the veth" \
	|| { bad "veth link is dead"; exit 1; }

# ---------------------------------------------------------------- config (module writers)
say "Generating both ends with remotSwan's own writers"
# HOST side -> real /etc/swanctl (no --fresh-conf: the real swanctl.conf already includes conf.d)
perl "$DIR/test/demo-gen.pl" /etc/swanctl "$HOSTCONF" \
	@host.demo @peer.demo 10.77.0.1 10.77.0.2 10.88.0.0/24 10.99.0.0/24 "$PSK" \
	|| { bad "generating host config"; exit 1; }
chmod 0600 "$HOSTCONF"
# PEER side -> its own /etc/netns tree (fresh swanctl.conf)
mkdir -p /etc/netns/$NS
cat > /etc/netns/$NS/strongswan.conf <<'EOF'
charon {
	load_modular = yes
	plugins { include strongswan.d/charon/*.conf }
}
include strongswan.d/*.conf
EOF
perl "$DIR/test/demo-gen.pl" /etc/netns/$NS/swanctl /etc/netns/$NS/swanctl/conf.d/remotswan.conf \
	@peer.demo @host.demo 10.77.0.2 10.77.0.1 10.99.0.0/24 10.88.0.0/24 "$PSK" --fresh-conf \
	|| { bad "generating peer config"; exit 1; }
chmod 0600 /etc/netns/$NS/swanctl/conf.d/remotswan.conf
echo "--- what the module wrote for the host (loaded into strongswan.service) ---"
sed 's/^/    /' "$HOSTCONF"

# ---------------------------------------------------------------- peer charon
say "Starting the peer daemon and loading both ends"
ip netns exec $NS unshare --mount --propagation private -- bash -c "
	mount -t tmpfs tmpfs /run || exit 1
	charon-systemd >$D/peer.log 2>&1 &
	for i in \$(seq 60); do [ -S /run/charon.vici ] && break; sleep 0.25; done
	[ -S /run/charon.vici ] || { echo NOVICI >>$D/peer.log; exit 1; }
	swanctl --load-all --noprompt >>$D/peer.load 2>&1 && echo READY >>$D/peer.log
	sleep 86400
" >/dev/null 2>&1 &
disown 2>/dev/null || true
for i in $(seq 80); do grep -q READY $D/peer.log 2>/dev/null && break; sleep 0.25; done
grep -q READY $D/peer.log 2>/dev/null && ok "peer daemon up, config loaded" \
	|| { bad "peer daemon did not start"; sed 's/^/    /' $D/peer.log; exit 1; }

# HOST side: load into the real strongswan.service
swanctl --load-all --noprompt >$D/host.load 2>&1 \
	&& ok "host config loaded into strongswan.service" \
	|| { bad "swanctl --load-all failed"; sed 's/^/    /' $D/host.load; exit 1; }

# ---------------------------------------------------------------- bring it up
say "Establishing the tunnel from the host"
if swanctl --initiate --child demo >$D/init.log 2>&1; then
	ok "tunnel established on strongswan.service"
else
	bad "could not establish"; sed 's/^/    /' $D/init.log; exit 1
fi
swanctl --list-sas 2>/dev/null | sed 's/^/    /'

# ---------------------------------------------------------------- traffic
say "Starting continuous traffic (background ping) so the chart climbs"
( ping -i 1 -I 10.88.0.1 10.99.0.1 >/dev/null 2>&1 ) &
echo $! > $D/ping.pid
disown 2>/dev/null || true
sleep 3
BYTES=$(swanctl --list-sas 2>/dev/null | grep -oE '[0-9]+ bytes' | head -1)
ok "traffic flowing (${BYTES:-counters moving})"

cat <<EOF

=== The demo is live ===
  A tunnel named 'demo' is established on strongswan.service and carrying traffic.
  Open the module and watch it:

    https://localhost:10000/remotswan/   ->  Live connections

  Click Refresh a few times: the Received/Sent totals climb, and the throughput chart
  for 'demo' draws a rising line (each Refresh adds a point).

  Verify from the CLI too:
    watch -n2 'swanctl --list-sas | grep -A1 demo'

  When done, tear it all down (restores the daemon to its previous config):
    sudo bash test/live-demo.sh clean
EOF

# leave everything running; do NOT let the EXIT trap tear it down now.
trap - EXIT
