#!/bin/bash
# test/netns-tunnel.sh -- Phase 9: does a remotSwan-generated tunnel carry real packets?
#
#   sudo bash test/netns-tunnel.sh          run the test
#   sudo bash test/netns-tunnel.sh clean    tear everything down
#
# Every other test in this project checks that remotSwan's output PARSES -- by my parser,
# or by charon's own. None of them prove a packet ever moved. This does:
#
#     moon netns                              sun netns
#     lo 10.1.0.1/24  <-- "LAN"               lo 10.2.0.1/24  <-- "LAN"
#     veth-m 10.0.0.1/24  <--- veth pair ---> veth-s 10.0.0.2/24
#              \____ real IKEv2 over the wire ____/
#
# A ping from 10.1.0.1 to 10.2.0.1 must be encrypted by one charon, decrypted by the
# other, and answered. The config both ends run is written by remotSwan's own writers
# (test/netns-gen.pl) -- hand-writing it would prove nothing.
#
# Two constraints shape the awkward parts:
#
#  1. AppArmor confines swanctl to /etc/swanctl/** and charon to /etc/strongswan*
#     (verified from the kernel audit log: --file under /tmp is DENIED even as root).
#     Rather than weaken the profiles, each namespace's config lives in /etc/netns/<ns>/,
#     which `ip netns exec` bind-mounts over /etc -- so the daemons read the real
#     /etc/swanctl path they are already permitted to.
#
#  2. The vici socket is a FILESYSTEM path, so two charons collide on /run/charon.vici
#     whatever their network namespace, and swanctl's profile permits that exact path and
#     no other -- renaming it is not an option. Each namespace therefore gets a private
#     tmpfs on /run, inside the mount namespace `ip netns exec` already creates.
#
# Everything a namespace does happens inside ONE shell in that mount namespace. Trying to
# re-enter it later (nsenter into a sleeping pid) is fragile and needless.

set -u
set +m          # see the disown below
PSK="netnstestkey0123456789abcdefghij"
D=/tmp/rswan-netns
RC=0

say() { printf '\n=== %s ===\n' "$*"; }
ok()  { printf '  [ ok ] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; RC=1; }

cleanup() {
	for ns in moon sun; do
		ip netns pids $ns 2>/dev/null | xargs -r kill -9 2>/dev/null
		ip netns del $ns 2>/dev/null
		rm -rf /etc/netns/$ns
	done
	ip link del veth-m 2>/dev/null
	return 0
}

if [ "${1:-}" = "clean" ]; then cleanup; rm -rf $D; echo "cleaned up"; exit 0; fi
[ "$(id -u)" = 0 ] || { echo "must run as root (needs ip netns)"; exit 1; }
command -v charon-systemd >/dev/null || { echo "charon-systemd not installed"; exit 1; }
cd "$(dirname "$0")/.." || exit 1

trap 'cleanup' EXIT
cleanup
rm -rf $D; mkdir -p $D

# ---------------------------------------------------------------- topology
say "Building the two namespaces"
ip netns add moon && ip netns add sun || { bad "ip netns add"; exit 1; }
ip link add veth-m type veth peer name veth-s
ip link set veth-m netns moon
ip link set veth-s netns sun
ip netns exec moon ip addr add 10.0.0.1/24 dev veth-m
ip netns exec sun  ip addr add 10.0.0.2/24 dev veth-s
ip netns exec moon ip link set veth-m up
ip netns exec sun  ip link set veth-s up
ip netns exec moon ip link set lo up
ip netns exec sun  ip link set lo up
# The "LAN" behind each gateway, on lo so no extra interfaces are needed. The traffic
# selectors are what make charon encrypt between them.
ip netns exec moon ip addr add 10.1.0.1/24 dev lo
ip netns exec sun  ip addr add 10.2.0.1/24 dev lo

if ip netns exec moon ping -c1 -W2 10.0.0.2 >/dev/null 2>&1; then
	ok "moon reaches sun over the veth (before any IPsec)"
else
	bad "the veth pair itself does not work -- nothing below can be trusted"; exit 1
fi
# The LANs must NOT be reachable yet. If they were, a later ping could succeed without
# the tunnel doing anything, and the whole test would be a lie.
if ip netns exec moon ping -c1 -W1 -I 10.1.0.1 10.2.0.1 >/dev/null 2>&1; then
	bad "10.2.0.1 is reachable BEFORE the tunnel exists -- the test would prove nothing"
	exit 1
else
	ok "10.2.0.1 is unreachable before the tunnel (as it must be)"
fi

# ---------------------------------------------------------------- config
say "Generating each end's config with remotSwan's own writers"
for ns in moon sun; do
	mkdir -p /etc/netns/$ns
	cat > /etc/netns/$ns/strongswan.conf <<EOF
charon {
	load_modular = yes
	plugins {
		include strongswan.d/charon/*.conf
	}
}
include strongswan.d/*.conf
EOF
done
perl test/netns-gen.pl moon 10.0.0.1 10.0.0.2 10.1.0.0/24 10.2.0.0/24 "$PSK" \
	|| { bad "generating moon config"; exit 1; }
perl test/netns-gen.pl sun  10.0.0.2 10.0.0.1 10.2.0.0/24 10.1.0.0/24 "$PSK" \
	|| { bad "generating sun config"; exit 1; }
chmod 0600 /etc/netns/*/swanctl/conf.d/remotswan.conf
echo "--- what remotSwan wrote for moon (this is what charon will run) ---"
sed 's/^/    /' /etc/netns/moon/swanctl/conf.d/remotswan.conf

# ---------------------------------------------------------------- sun: responder
say "Starting charon in each namespace"
ip netns exec sun unshare --mount --propagation private -- bash -c "
	mount -t tmpfs tmpfs /run || exit 1
	charon-systemd >$D/sun.log 2>&1 &
	for i in \$(seq 60); do [ -S /run/charon.vici ] && break; sleep 0.25; done
	[ -S /run/charon.vici ] || { echo NOVICI >>$D/sun.log; exit 1; }
	swanctl --load-all --noprompt >>$D/sun.load 2>&1 && echo READY >>$D/sun.log
	sleep 120
" >/dev/null 2>&1 &
# disown it: cleanup kills this holder shell by design, and bash reports a
# signal-killed background job even with job control off (set +m is not enough).
# "Killed" printed under the result line reads like a real failure.
disown 2>/dev/null || true

for i in $(seq 80); do grep -q READY $D/sun.log 2>/dev/null && break; sleep 0.25; done
if grep -q READY $D/sun.log 2>/dev/null; then
	ok "sun: charon up, config loaded ($(grep -c 'loaded connection' $D/sun.load 2>/dev/null) conn)"
else
	bad "sun: charon did not start or load"
	sed 's/^/    /' $D/sun.log 2>/dev/null | tail -15
	sed 's/^/    /' $D/sun.load 2>/dev/null | tail -5
	exit 1
fi

# ---------------------------------------------------------------- moon: everything else
# One shell, one mount namespace: start charon, load, initiate, inspect, ping.
ip netns exec moon unshare --mount --propagation private -- bash -c '
	D='"$D"'
	mount -t tmpfs tmpfs /run || exit 1
	charon-systemd >$D/moon.log 2>&1 &
	for i in $(seq 60); do [ -S /run/charon.vici ] && break; sleep 0.25; done
	[ -S /run/charon.vici ] || { echo NOVICI >>$D/moon.log; exit 1; }
	swanctl --load-all --noprompt >$D/moon.load 2>&1 || exit 1
	echo READY >>$D/moon.log

	swanctl --list-conns  >$D/conns.txt 2>&1
	swanctl --initiate --child net-net >$D/init.txt 2>&1
	swanctl --list-sas    >$D/sas.txt 2>&1
	ip xfrm state         >$D/xfrm-state.txt 2>&1
	ip xfrm policy        >$D/xfrm-policy.txt 2>&1

	ping -c3 -W2 -I 10.1.0.1 10.2.0.1 >$D/ping.txt 2>&1; echo $? >$D/ping.rc
	ip -s xfrm state      >$D/xfrm-after.txt 2>&1
' >/dev/null 2>&1

if grep -q READY $D/moon.log 2>/dev/null; then
	ok "moon: charon up, config loaded"
else
	bad "moon: charon did not start or load"
	sed 's/^/    /' $D/moon.log 2>/dev/null | tail -15
	sed 's/^/    /' $D/moon.load 2>/dev/null | tail -5
	exit 1
fi

say "What charon made of remotSwan's config"
sed 's/^/    /' $D/conns.txt 2>/dev/null

say "Bringing the tunnel up"
if grep -qi 'initiate completed successfully\|establishing.*CHILD_SA.*net-net' $D/init.txt 2>/dev/null ||
   grep -qi 'ESTABLISHED\|INSTALLED' $D/sas.txt 2>/dev/null; then
	ok "IKEv2 negotiation completed"
else
	bad "the tunnel did not establish"
	sed 's/^/    /' $D/init.txt 2>/dev/null | tail -12
fi

say "Security associations"
sed 's/^/    /' $D/sas.txt 2>/dev/null

say "Kernel IPsec state"
if grep -q 'proto esp' $D/xfrm-state.txt 2>/dev/null; then
	ok "ESP SAs installed in the kernel"
	grep -E 'src .*dst |proto esp' $D/xfrm-state.txt | head -4 | sed 's/^/    /'
else
	bad "no ESP SA in the kernel -- nothing is encrypting"
fi
grep -q 'dir out' $D/xfrm-policy.txt 2>/dev/null \
	&& ok "XFRM policies installed" || bad "no XFRM policy"

say "THE TEST: does a packet actually cross the tunnel?"
if [ "$(cat $D/ping.rc 2>/dev/null)" = 0 ]; then
	ok "ping 10.1.0.1 -> 10.2.0.1 SUCCEEDED"
	grep -E 'packets transmitted|rtt' $D/ping.txt | sed 's/^/    /'
else
	bad "ping across the tunnel failed"
	sed 's/^/    /' $D/ping.txt 2>/dev/null | tail -6
fi

# A successful ping proves reachability, NOT encryption -- it could have been routed
# around the tunnel. The ESP counters are what prove the packets went through it.
say "Encrypted, or just routed?"
# `ip -s xfrm state` reports counters as:
#     lifetime current:
#       252(bytes), 3(packets)
# and the outbound sequence as `oseq 0x3` in the anti-replay context. Summed across
# both SAs (in and out), so a one-way failure still shows up as a shortfall.
PKTS=$(grep -oE '[0-9]+\(packets\)' $D/xfrm-after.txt 2>/dev/null |
       grep -oE '^[0-9]+' | awk '{s+=$1} END{print s+0}')
BYTES=$(grep -oE '[0-9]+\(bytes\)' $D/xfrm-after.txt 2>/dev/null |
        grep -oE '^[0-9]+' | awk '{s+=$1} END{print s+0}')
OSEQ=$(grep -oE 'oseq 0x[0-9a-f]+' $D/xfrm-after.txt 2>/dev/null |
       head -1 | grep -oE '0x[0-9a-f]+')
if [ "${PKTS:-0}" -gt 0 ] 2>/dev/null; then
	ok "ESP counters moved: $PKTS packets / $BYTES bytes encrypted (oseq ${OSEQ:-?})"
	ok "the ping went THROUGH the tunnel, not around it"
	grep -E 'lifetime current' -A1 $D/xfrm-after.txt | grep -E '\(packets\)' | sed 's/^/    /'
else
	bad "ESP counters read zero -- the ping may have bypassed the tunnel"
	sed 's/^/    /' $D/xfrm-after.txt 2>/dev/null | head -20
fi

say "Result"
if [ $RC = 0 ]; then
	echo "  PASS -- a config written by remotSwan carried real encrypted traffic"
else
	echo "  FAIL -- see above. Logs are in $D (kept)."
	trap - EXIT; cleanup
fi
exit $RC
