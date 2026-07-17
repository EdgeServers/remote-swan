#!/usr/bin/perl
# test/trust.pl -- THE acceptance test for the write path.
#
# Run:  perl test/trust.pl
#
# The whole splice-not-regenerate design exists to satisfy one promise: remotSwan can be
# pointed at a hand-tuned ipsec.conf and will not damage it. Everything the UI does not
# model must survive a save byte-for-byte.
#
# The reference implementation FAILS this test. /usr/share/webmin/ipsec/ipsec-lib.pl:112
# conn_lines() rebuilds each conn body from a hash and sorts the keys alphabetically, so
# editing any single field strips that conn's comments and reorders every directive in it.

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
sub is { my ($g,$w,$m)=@_; &ok(defined($g) && $g eq $w,
                               "$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }

my $fx = "/tmp/rswan-trust"; mkdir($fx);
my $n = 0;
sub fresh {
	my ($content) = @_;
	my $p = "$fx/t".(++$n).".conf";
	open(my $h, ">", $p); print $h $content; close($h);
	delete $WebminCore::FLC{$p};
	$config{'ipsec_conf'} = $p;
	return $p;
}
sub slurp { my ($p)=@_; open(my $h,"<",$p); local $/; my $c=<$h>; close($h); return $c; }

# A deliberately hostile, hand-tuned config: comments everywhere (including inline and
# mid-conn), a non-alphabetical directive order, an unmodelled directive, an also= chain,
# and blank lines used for grouping.
my $ORIG = <<'CONF';
# /etc/ipsec.conf - hand tuned, DO NOT let a GUI eat this file
config setup
	charondebug="ike 2, knl 2"	# noisy on purpose

conn %default
	keyexchange=ikev2
	ikelifetime=4h
	keylife=1h
	rekeymargin=9m

# Shared crypto policy for all branch links.
# Reviewed by security 2024-11-03, do not weaken.
conn crypto-base
	ike=aes256-sha256-modp2048!
	esp=aes256-sha256-modp2048!

conn hq-branch
	also=crypto-base
	# The branch router is behind NAT, hence forceencaps.
	forceencaps=yes
	right=198.51.100.5		# branch WAN, static
	rightid=@branch.example.com
	rightsubnet=10.2.0.0/16
	left=192.0.2.1
	leftid=@hq.example.com
	leftsubnet=10.1.0.0/16
	authby=secret
	auto=start
	# remotSwan does not model this one; it MUST survive untouched:
	leftupdown=/usr/local/sbin/branch-hook.sh
	somefuturedirective=xyzzy

conn other-tunnel
	left=192.0.2.1
	right=203.0.113.9
	auto=add
CONF

# ---------------------------------------------------------------------------
print "== 1. Editing one field must not disturb anything else ==\n";
# ---------------------------------------------------------------------------
{
	my $p = &fresh($ORIG);
	my $conf = &get_stroke_config();
	my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;
	my $t = &stroke_to_canonical($conf, $s);

	# change exactly one thing: the remote endpoint address
	$t->{'remote'}->{'addrs'} = '198.51.100.99';
	&save_stroke_tunnel($t);

	my @before = split(/\n/, $ORIG, -1);
	my @after  = split(/\n/, &slurp($p), -1);
	&is(scalar(@after), scalar(@before), "line count unchanged");

	my @diff = grep { $before[$_] ne $after[$_] } (0 .. $#before);
	&is(scalar(@diff), 1, "exactly one line changed (changed: ".
	    join(", ", map { $_+1 } @diff).")");
	&ok($after[$diff[0]] =~ /right=198\.51\.100\.99/, "the new value was written");

	# and the promise:
	&ok($after[$diff[0]] =~ /# branch WAN, static/,
	    "INLINE COMMENT on the edited line survived: '".$after[$diff[0]]."'");

	my $cb = () = $ORIG =~ /^\s*#/mg;
	my $ca = () = &slurp($p) =~ /^\s*#/mg;
	&is($ca, $cb, "comment count unchanged");
	&ok(&slurp($p) =~ /Reviewed by security 2024-11-03/, "security review comment intact");
	&ok(&slurp($p) =~ /branch router is behind NAT/, "mid-conn comment intact");
	&ok(&slurp($p) =~ m{leftupdown=/usr/local/sbin/branch-hook\.sh},
	    "UNMODELLED directive leftupdown survived");
	&ok(&slurp($p) =~ /somefuturedirective=xyzzy/,
	    "UNMODELLED directive somefuturedirective survived");
}

# ---------------------------------------------------------------------------
print "== 2. Directive ORDER must be preserved (the stock module re-sorts) ==\n";
# ---------------------------------------------------------------------------
{
	my $p = &fresh($ORIG);
	my $conf = &get_stroke_config();
	my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;
	my $t = &stroke_to_canonical($conf, $s);
	$t->{'remote'}->{'addrs'} = '198.51.100.99';
	&save_stroke_tunnel($t);

	# In the source, right= comes BEFORE left=. Alphabetical regeneration would flip them.
	my $c = &slurp($p);
	my ($ri) = $c =~ /\A(.*?)\n\s*right=198/s;
	my ($li) = $c =~ /\A(.*?)\n\s*left=192/s;
	&ok(length($ri) < length($li),
	    "source order kept: right= must still precede left= (alphabetical sort would flip)");
	&ok($c =~ /also=crypto-base\n\s*# The branch router/,
	    "also= still first in the conn, comment still after it");
}

# ---------------------------------------------------------------------------
print "== 3. Inherited values must NOT be materialised into the conn ==\n";
# ---------------------------------------------------------------------------
{
	my $p = &fresh($ORIG);
	my $conf = &get_stroke_config();
	my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;
	my $t = &stroke_to_canonical($conf, $s);
	# touch something unrelated; keyexchange/ike/esp are all inherited
	$t->{'remote'}->{'addrs'} = '198.51.100.99';
	&save_stroke_tunnel($t);

	my $c = &slurp($p);
	my ($conn) = $c =~ /^conn hq-branch$(.*?)(?=^conn |\z)/ms;
	&ok($conn !~ /keyexchange=/,
	    "keyexchange (from %default) must NOT be copied into the conn -- that would ".
	    "silently detach it from %default");
	&ok($conn !~ /^\s*esp=/m,
	    "esp (from also=crypto-base) must NOT be copied into the conn");
	&ok($conn !~ /^\s*ike=/m, "ike (from also=crypto-base) must NOT be copied into the conn");
	&ok($conn =~ /also=crypto-base/, "also= itself preserved");
	# and %default is untouched
	&ok($c =~ /conn %default\n\tkeyexchange=ikev2\n\tikelifetime=4h/,
	    "conn %default block untouched");
}

# ---------------------------------------------------------------------------
print "== 4. Changing an INHERITED value materialises it (override), once ==\n";
# ---------------------------------------------------------------------------
{
	my $p = &fresh($ORIG);
	my $conf = &get_stroke_config();
	my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;
	my $t = &stroke_to_canonical($conf, $s);
	&is($t->{'version'}, 2, "precondition: inherits ikev2");
	$t->{'version'} = 1;                       # override %default
	&save_stroke_tunnel($t);

	my $c = &slurp($p);
	my ($conn) = $c =~ /^conn hq-branch$(.*?)(?=^conn |\z)/ms;
	&ok($conn =~ /keyexchange=ikev1/, "overridden value materialised in the conn");
	my $cnt = () = $conn =~ /keyexchange=/g;
	&is($cnt, 1, "materialised exactly once");
	&ok($c =~ /conn %default\n\tkeyexchange=ikev2/, "%default itself NOT modified");
}

# ---------------------------------------------------------------------------
print "== 5. Clearing a value removes only an OWNED directive ==\n";
# ---------------------------------------------------------------------------
{
	my $p = &fresh($ORIG);
	my $conf = &get_stroke_config();
	my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;
	my $t = &stroke_to_canonical($conf, $s);
	$t->{'encap'} = undef;                     # forceencaps=yes IS owned by the conn
	&save_stroke_tunnel($t);
	my $c = &slurp($p);
	my ($conn) = $c =~ /^conn hq-branch$(.*?)(?=^conn |\z)/ms;
	# Anchor on the DIRECTIVE. The surviving comment mentions "forceencaps" by name,
	# so an unanchored match here tests nothing (it did, at first, and failed).
	&ok($conn !~ /^\s*forceencaps=/m, "owned directive removed when cleared");
	&ok($conn =~ /# The branch router is behind NAT, hence forceencaps\./,
	    "the comment above the removed directive survives, verbatim, ".
	    "even though it names the directive we just deleted");
	&ok($conn =~ /right=198\.51\.100\.5/, "neighbouring directives untouched");
}

# ---------------------------------------------------------------------------
print "== 6. Other conns in the file are never touched ==\n";
# ---------------------------------------------------------------------------
{
	my $p = &fresh($ORIG);
	my $conf = &get_stroke_config();
	my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;
	my $t = &stroke_to_canonical($conf, $s);
	$t->{'remote'}->{'addrs'} = '198.51.100.99';
	&save_stroke_tunnel($t);
	my $c = &slurp($p);
	&ok($c =~ /conn other-tunnel\n\tleft=192\.0\.2\.1\n\tright=203\.0\.113\.9\n\tauto=add/,
	    "unrelated conn byte-identical");
	&ok($c =~ /conn crypto-base\n\tike=aes256-sha256-modp2048!\n\tesp=aes256-sha256-modp2048!/,
	    "also= source conn byte-identical");
	&ok($c =~ /^config setup\n\tcharondebug="ike 2, knl 2"\t# noisy on purpose/m,
	    "config setup section byte-identical, inline comment intact");
}

# ---------------------------------------------------------------------------
print "== 7. Save with NO changes must be a true no-op ==\n";
# ---------------------------------------------------------------------------
{
	my $p = &fresh($ORIG);
	my $conf = &get_stroke_config();
	my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;
	my $t = &stroke_to_canonical($conf, $s);
	my $r = &save_stroke_tunnel($t);          # nothing modified
	&is($r, 0, "save reports 'no changes made'");
	&is(&slurp($p), $ORIG, "file is BYTE-IDENTICAL after a no-change save");
}

# ---------------------------------------------------------------------------
print "== 8. Round-trip through the model is stable ==\n";
# ---------------------------------------------------------------------------
{
	my $p = &fresh($ORIG);
	for my $i (1 .. 3) {
		delete $WebminCore::FLC{$p};
		my $conf = &get_stroke_config();
		my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;
		my $t = &stroke_to_canonical($conf, $s);
		&save_stroke_tunnel($t);
		}
	&is(&slurp($p), $ORIG, "3 read/write cycles leave the file byte-identical");
}

# ---------------------------------------------------------------------------
print "== 9. Un-representable conversions ERROR rather than lose data ==\n";
# ---------------------------------------------------------------------------
{
	&fresh($ORIG);
	my $conf = &get_stroke_config();
	my ($s) = grep { $_->{'name'} eq 'hq-branch' } @$conf;

	my $t = &stroke_to_canonical($conf, $s);
	push(@{$t->{'children'}}, { %{$t->{'children'}->[0]}, 'name' => 'second' });
	eval { &canonical_to_stroke($t) };
	&ok($@, "2 children on a stroke conn must error, not silently drop one");

	$t = &stroke_to_canonical($conf, $s);
	$t->{'local'}->{'auths'} = [ map { { 'auth' => 'psk', 'certs' => [], 'cacerts' => [] } }
				     (1 .. 3) ];
	eval { &canonical_to_stroke($t) };
	&ok($@, "3 auth rounds on a stroke conn must error (ipsec.conf has 2 slots)");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail ? 1 : 0);
