#!/usr/bin/perl
# test/stroke.pl -- Phase 2 gate for stroke-backend.pl
#
# Run:  perl test/stroke.pl
#
# Focus is the two mappings most likely to be silently wrong:
#   * also= / conn %default inheritance (must resolve for display, but the writer must
#     still know which keys the conn does NOT own)
#   * lifetime semantics (ipsec.conf hard-limit -> swanctl soft-rekey), where a plausible
#     1:1 map silently changes production rekey behaviour

use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
# Load in the same order production does: remotswan-lib.pl first (it owns the
# backend-neutral helpers), then the backend, exactly as its load_backend() does.
# Loading the backend alone makes this test HARDER than reality; hand-feeding it
# dependencies would make it EASIER. Either way it stops testing what actually runs.
do './remotswan-lib.pl'; die $@ if $@;
do './stroke-backend.pl'; die $@ if $@;

my ($pass, $fail) = (0, 0);
# NOTE the pop. A regex match in LIST context returns () on failure, not 0 -- so
# `&ok($x =~ /re/, "msg")` collapses to `&ok("msg")`, $c becomes the truthy message,
# and a FAILING assertion silently PASSES. (& bypasses prototypes, so ($$) is no help.)
# Popping the message off the end survives the collapse: an empty @_ means the match
# returned nothing, i.e. it failed.
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if($c){$pass++} else {$fail++; print "  FAIL: $m\n"}
         # Return the CONDITION, not $pass++ -- post-increment yields the OLD value, so
         # `&ok(...) or do {...}` fired on a PASSING assertion whenever $pass was still 0.
         return $c ? 1 : 0; }
sub is { my ($got,$want,$m)=@_; &ok(defined($got) && $got eq $want,
                                    "$m: got '".(defined($got)?$got:'undef')."' want '$want'"); }

my $fx = "/tmp/rswan-stroke"; mkdir($fx);
sub fixture { my ($n,$c)=@_; my $p="$fx/$n"; open(my $h,">",$p); print $h $c; close($h);
              $WebminCore::FLC{$p} = undef; delete $WebminCore::FLC{$p}; return $p; }

# ---------------------------------------------------------------- basic site-to-site
print "== Basic site-to-site conn ==\n";
$config{'ipsec_conf'} = &fixture("basic.conf", <<'EOF');
# a hand-written config, with comments we must never destroy
config setup
	charondebug="ike 2"

conn %default
	keyexchange=ikev2
	ikelifetime=4h
	keylife=1h
	rekeymargin=9m

conn net-net
	left=192.0.2.1
	leftid=@moon.example.org
	leftsubnet=10.1.0.0/16
	right=198.51.100.1
	rightid=@sun.example.org
	rightsubnet=10.2.0.0/16
	authby=secret
	esp=aes256-sha256-modp2048!
	auto=start
	# a directive remotSwan does not model:
	leftfirewall=yes
	somefuturedirective=xyzzy

conn roadwarriors
	left=192.0.2.1
	right=%any
	rightsourceip=10.9.0.0/24
	leftauth=pubkey
	rightauth=eap-mschapv2
	auto=add
EOF

my $conf = &get_stroke_config();
&is(scalar(@$conf), 4, "section count (config setup + 3 conns)");

my @t = &list_stroke_tunnels();   # show_default_conn=1 in config-debian-linux
&is(scalar(@t), 3, "tunnel count incl %default");

my ($net) = grep { $_->{'name'} eq 'net-net' } @t;
&ok($net, "net-net conn found") or exit 1;
&is($net->{'kind'}, 'site', "kind");
&is($net->{'version'}, 2, "IKE version inherited from %default");
&is($net->{'local'}->{'addrs'}, '192.0.2.1', "local addr");
&is($net->{'remote'}->{'addrs'}, '198.51.100.1', "remote addr");
&is($net->{'children'}->[0]->{'local_ts'}->[0], '10.1.0.0/16', "local TS");
&is($net->{'children'}->[0]->{'remote_ts'}->[0], '10.2.0.0/16', "remote TS");
&is($net->{'children'}->[0]->{'start_action'}, 'start', "auto=start -> start_action");

# authby=secret must become a psk auth round on BOTH sides
&is($net->{'local'}->{'auths'}->[0]->{'auth'}, 'psk', "authby=secret -> local psk");
&is($net->{'remote'}->{'auths'}->[0]->{'auth'}, 'psk', "authby=secret -> remote psk");
&is($net->{'local'}->{'auths'}->[0]->{'id'}, '@moon.example.org', "leftid");

# strict proposals: trailing '!'
&is($net->{'children'}->[0]->{'esp_proposals'}->[0], 'aes256-sha256-modp2048', "esp proposal parsed");
&is($net->{'children'}->[0]->{'strict'}, 1, "trailing '!' -> strict");

# ---------------------------------------------------------------- unknown bucket
print "== Unmodelled directives are preserved, not dropped ==\n";
&is($net->{'unknown'}->{'somefuturedirective'}, 'xyzzy',
    "unmodelled directive captured in 'unknown'");
&ok(!exists($net->{'unknown'}->{'left'}), "modelled directive wrongly in 'unknown'");
&ok(!exists($net->{'unknown'}->{'leftfirewall'}),
    "leftfirewall is in \@stroke_known so should not be 'unknown'");

# ---------------------------------------------------------------- inheritance
print "== %default inheritance ==\n";
&is($net->{'inherited'}->{'keyexchange'}, '%default',
    "keyexchange marked inherited from %default");
&ok(!exists($net->{'inherited'}->{'left'}), "conn's OWN directive must not be marked inherited");
&ok(!exists($net->{'raw'}->{'values'}->{'keyexchange'}),
    "CRITICAL: inherited value must NOT be written into the conn's own raw values -- ".
    "that would detach it from %default on save");

# ---------------------------------------------------------------- lifetimes
print "== Lifetime semantics (ipsec.conf hard-limit -> swanctl soft-rekey) ==\n";
# ikelifetime=4h, rekeymargin=9m  =>  life_time=4h, rekey_time=4h-9m=3h51m=13860s
&is($net->{'life_time'}, '4h', "IKE life_time = ikelifetime");
&is(&parse_duration($net->{'rekey_time'}), 13860, "IKE rekey_time = ikelifetime - rekeymargin");
&ok($net->{'rekey_time'} ne '4h',
    "REGRESSION: rekey_time must not equal ikelifetime -- that moves the rekey point ".
    "out to hard expiry and silently changes rekey behaviour");
# keylife=1h, margin 9m => 3600-540 = 3060
&is($net->{'child_life_time'}, '1h', "child life_time = keylife");
&is(&parse_duration($net->{'child_rekey_time'}), 3060, "child rekey_time = keylife - rekeymargin");

# ---------------------------------------------------------------- road-warrior
print "== Road-warrior detection ==\n";
my ($rw) = grep { $_->{'name'} eq 'roadwarriors' } @t;
&ok($rw, "roadwarriors conn found") or exit 1;
&is($rw->{'kind'}, 'roadwarrior', "right=%any -> roadwarrior");
&is($rw->{'local'}->{'auths'}->[0]->{'auth'}, 'pubkey', "local pubkey round");
&is($rw->{'remote'}->{'auths'}->[0]->{'auth'}, 'eap-mschapv2', "remote EAP round");

# ---------------------------------------------------------------- also=
print "== also= inheritance, incl. multi-level and cycles ==\n";
$config{'ipsec_conf'} = &fixture("also.conf", <<'EOF');
conn base
	keyexchange=ikev2
	esp=aes256!
conn middle
	also=base
	dpdaction=restart
conn leaf
	also=middle
	left=1.2.3.4
	right=5.6.7.8
conn override
	also=base
	esp=aes128!
	left=1.1.1.1
	right=2.2.2.2
conn loop-a
	also=loop-b
	left=3.3.3.3
conn loop-b
	also=loop-a
	right=4.4.4.4
EOF
@t = &list_stroke_tunnels();
my ($leaf) = grep { $_->{'name'} eq 'leaf' } @t;
&is($leaf->{'version'}, 2, "also= resolves transitively (leaf -> middle -> base)");
&is($leaf->{'children'}->[0]->{'esp_proposals'}->[0], 'aes256',
    "multi-level also= pulls esp from base");
&is($leaf->{'inherited'}->{'dpdaction'}, 'middle', "inherited source tracked as 'middle'");
&ok($leaf->{'inherited'}->{'keyexchange'},
    "transitively inherited key marked inherited");

my ($ov) = grep { $_->{'name'} eq 'override' } @t;
&is($ov->{'children'}->[0]->{'esp_proposals'}->[0], 'aes128',
    "conn's own esp must override also= source");
&ok(!exists($ov->{'inherited'}->{'esp'}), "overridden key must not be marked inherited");

my ($la) = grep { $_->{'name'} eq 'loop-a' } @t;
&ok($la, "cyclic also= must not hang or crash");
&is($la->{'local'}->{'addrs'}, '3.3.3.3', "cyclic also=: own value still correct");

# ---------------------------------------------------------------- secrets
print "== ipsec.secrets parsing (incl. the ported continuation bug) ==\n";
$config{'ipsec_secrets'} = &fixture("secrets", <<'EOF');
# comment line
@moon.example.org @sun.example.org : PSK "sharedsecret"
192.0.2.1 : RSA moonKey.pem
user1 : EAP "userpass"
: PSK "anonymous psk"
@a.example.org
	@b.example.org : PSK "continued ids"
EOF
my @sec = &list_stroke_secrets();
&is(scalar(@sec), 5, "secret count");
&is($sec[0]->{'type'}, 'psk', "PSK type");
&is(scalar(@{$sec[0]->{'ids'}}), 2, "two ids on first secret");
&is($sec[0]->{'ids'}->[1], '@sun.example.org', "second id");
&is($sec[0]->{'secret'}, '"sharedsecret"', "secret value");
&is($sec[1]->{'type'}, 'rsa', "RSA type");
&is($sec[3]->{'type'}, 'psk', "anonymous (no ids) PSK");
&is(scalar(@{$sec[3]->{'ids'}}), 0, "anonymous PSK has no ids");
# the continuation case -- the one ipsec-lib.pl:369 gets right only by accident
&is($sec[4]->{'type'}, 'psk', "continuation-line secret type");
&is($sec[4]->{'ids'}->[0], '@a.example.org', "continuation: first id");
&is($sec[4]->{'ids'}->[1], '@b.example.org', "continuation: id from continued line");
&is($sec[4]->{'line'}, 5, "continuation: start line");
&is($sec[4]->{'eline'}, 6, "continuation: end line spans both lines");

# ---------------------------------------------------------------- duration helpers
print "== Duration round-trip ==\n";
&is(&parse_duration('4h'), 14400, "4h");
&is(&parse_duration('9m'), 540, "9m");
&is(&parse_duration('30'), 30, "bare number = seconds");
&is(&parse_duration('1d'), 86400, "1d");
&is(&format_duration(14400), '4h', "14400 -> 4h");
&is(&format_duration(13860), '231m', "13860 -> 231m (no exact hour)");
&is(&format_duration(90), '90s', "90 -> 90s");

# ---------------------------------------------------------------- empty/fresh box
print "== Fresh Ubuntu box (ipsec.conf = 'config setup' only) ==\n";
$config{'ipsec_conf'} = &fixture("fresh.conf", "# ipsec.conf - strongSwan config\n\nconfig setup\n\n");
@t = &list_stroke_tunnels();
&is(scalar(@t), 0, "no tunnels on a fresh install");
&ok(!&stroke_has_conns_shim(), "has_conns false on a fresh install");
sub stroke_has_conns_shim {
	my $lref = &read_file_lines($config{'ipsec_conf'}, 1);
	foreach my $l (@$lref) { my $t=$l; $t=~s/#.*$//;
		return 1 if ($t =~ /^\s*conn\s+(\S+)/ && $1 ne '%default'); }
	return 0;
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail ? 1 : 0);
