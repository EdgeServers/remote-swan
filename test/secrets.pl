#!/usr/bin/perl
# test/secrets.pl -- Phase 7. The security properties, not just the parsing.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'stroke';
do './remotswan-lib.pl'; die $@ if $@;
do './stroke-backend.pl'; die $@ if $@;

my ($pass,$fail)=(0,0);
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
sub is { my ($g,$w,$m)=@_; &ok(defined($g)&&$g eq $w,"$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }
my $fx="/tmp/rswan-sec"; mkdir($fx);
sub slurp { my ($p)=@_; do { local $/; open(my $h,"<",$p); my $x=<$h>; close($h); $x } }

print "== the shipped ACL defaults are the ones we mean to ship ==\n";
# defaultacl is what get_module_acl() falls back to for any user with module access but no
# ACL of their own -- which on a fresh install includes root. These are the privileges most
# people actually run with, so every value here is pinned: changing one changes what
# everybody gets, and that should never happen as a side effect of something else.
#
# secrets=2 is deliberate (5e29f26). It grants the Secrets menu, the tunnel editor's inline
# PSK field, private-key upload, and the cleartext reveal in list_secrets.cgi:35. It was 0,
# which hid all of that from everyone including root with no explanation, making the module
# look broken. The trade-off is accepted -- reaching this module already implies enough
# access to read swanctl.conf and ipsec.secrets directly -- but this IS the setting that
# exposes key material in cleartext, so it is asserted rather than assumed.
my %def; &read_file("./defaultacl", \%def);
&is($def{'secrets'}, '2', "secrets: edit -- deliberate, and it grants cleartext PSK reveal");
&is($def{'raw'},     '0', "raw config editor stays OFF by default");
&is($def{'tunnels'}, '2', "tunnels: edit");
&is($def{'certs'},   '1', "certs: view only");
&is($def{'pools'},   '1', "pools: view only");
&is($def{'apply'},   '1', "apply: allowed");
&is($def{'control'}, '1', "control: allowed");
&is($def{'up'},      '1', "up/down: allowed");
&is($def{'logs'},    '1', "logs: allowed");
&is($def{'sysinfo'}, '1', "sysinfo: allowed");

print "== mask_secret never leaks the value ==\n";
foreach my $v ('hunter2', 'a', 'x' x 200, 'p@ss w#rd"quoted', '0') {
    my $m = &mask_secret($v);
    &ok(index($m, $v) < 0, "mask must not contain the secret: '".substr($v,0,12)."'");
    &ok($m =~ /bull/, "mask should render bullets");
}
&is(&mask_secret(''), '', "empty secret masks to empty");
&is(&mask_secret(undef), '', "undef secret masks to empty");
# Length must not leak either -- a fixed-width mask says nothing about the key.
&ok(&mask_secret('a') eq &mask_secret('x' x 200),
    "mask width must not reveal secret length");

print "== generate_psk ==\n";
my $k1 = &generate_psk();
my $k2 = &generate_psk();
&ok(length($k1) >= 40, "32 random bytes should base64 to >=40 chars, got ".length($k1));
&ok($k1 ne $k2, "two generated keys must differ");
&ok($k1 !~ /\s/, "generated key must not contain whitespace");
&ok($k1 =~ m{^[A-Za-z0-9+/=]+$}, "generated key should be base64: '$k1'");
my %seen; $seen{&generate_psk()}++ for (1..50);
&is(scalar(keys %seen), 50, "50 generated keys must all be distinct");

print "== 0600 is enforced on every secrets write ==\n";
# read_file_lines/flush_file_lines create files with the process umask -- 0022 on a
# default Ubuntu box -- so a fresh ipsec.secrets would be world-readable with every PSK
# in it. secure_secrets_file() runs after every write for exactly this reason.
my $sf = "$fx/ipsec.secrets";
unlink($sf);
$config{'ipsec_secrets'} = $sf;
umask(0022);
open(my $h, ">", $sf); print $h ""; close($h);
chmod(0644, $sf);
&ok((stat($sf))[2] & 0077, "precondition: file starts group/world readable");
delete $WebminCore::FLC{$sf};
&create_stroke_secret({ 'type'=>'psk', 'ids'=>['@hq'], 'secret'=>'"topsecret"' });
my $mode = (stat($sf))[2] & 07777;
&ok(!($mode & 0077), sprintf("secrets file must not be group/world readable, got %04o", $mode));
&is(sprintf("%04o",$mode), '0600', "secrets file must be exactly 0600");

print "== round-trip through ipsec.secrets ==\n";
delete $WebminCore::FLC{$sf};
my @s = &list_stroke_secrets();
&is(scalar(@s), 1, "one secret");
&is($s[0]->{'type'}, 'psk', "type");
&is($s[0]->{'ids'}->[0], '@hq', "id");
&is($s[0]->{'secret'}, '"topsecret"', "secret value round-trips");

print "== a value with spaces must be quoted, or the parser reads one word ==\n";
unlink($sf); delete $WebminCore::FLC{$sf};
open($h, ">", $sf); print $h ""; close($h); delete $WebminCore::FLC{$sf};
&create_stroke_secret({ 'type'=>'psk', 'ids'=>[], 'secret'=>'"two words"' });
delete $WebminCore::FLC{$sf};
@s = &list_stroke_secrets();
&is($s[0]->{'secret'}, '"two words"', "quoted multi-word secret survives");
&is(scalar(@{$s[0]->{'ids'}}), 0, "no ids = matches any peer");
&ok(&slurp($sf) =~ /^: PSK "two words"$/m, "anonymous secret written as ': PSK ...'");

print "== swanctl secrets ==\n";
$config{'backend'} = 'swanctl';
delete $INC{'./swanctl-backend.pl'};
do './swanctl-backend.pl'; die $@ if $@;
my $swf = "$fx/sw.conf";
open($h,">",$swf); print $h <<'C'; close($h);
secrets {
    ike-net-net {
        secret = "sharedkey"
        id-1 = @moon
        id-2 = @sun
    }
    eap-alice {
        secret = alicepass
        id = alice
    }
    private-hq {
        file = hqKey.pem
    }
}
C
delete $WebminCore::FLC{$swf};
$config{'swanctl_conf'} = $swf;
my @sw = &list_swanctl_secrets();
&is(scalar(@sw), 3, "three swanctl secrets");
my ($psk) = grep { $_->{'name'} eq 'ike-net-net' } @sw;
# The naming trap: swanctl spells a PSK as ike<suffix>, not psk<suffix>.
&is($psk->{'type'}, 'psk', "swanctl 'ike-' section maps to canonical type psk");
&is(scalar(@{$psk->{'ids'}}), 2, "id-1 and id-2 both collected");
&is($psk->{'ids'}->[0], '@moon', "id-1 first");
&is($psk->{'ids'}->[1], '@sun', "id-2 second");
&is($psk->{'secret'}, '"sharedkey"', "secret value");
my ($eap) = grep { $_->{'name'} eq 'eap-alice' } @sw;
&is($eap->{'type'}, 'eap', "eap- section");
&is($eap->{'ids'}->[0], 'alice', "bare 'id' key");
my ($pk) = grep { $_->{'name'} eq 'private-hq' } @sw;
&is($pk->{'type'}, 'private', "private- section");
&is($pk->{'file'}, 'hqKey.pem', "key file reference");
&ok(!defined($pk->{'secret'}), "unencrypted key has no passphrase");

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
