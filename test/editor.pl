#!/usr/bin/perl
# test/editor.pl -- Phase 5: editor validation + create/delete paths
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'stroke';
do './stroke-backend.pl'; die $@ if $@;
do './remotswan-lib.pl';  die $@ if $@;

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

print "== Subnet validation is DUAL-STACK (stock module is IPv4-only) ==\n";
# valid
foreach my $s ('10.1.0.0/16', '192.168.1.1/32', '0.0.0.0/0',
               '2001:db8::/32', 'fd00::/8', '::/0', '2001:db8:1:2::1/128') {
    &ok(!defined(&validate_subnet($s)), "should accept '$s': ".(&validate_subnet($s)//''));
}
# invalid
foreach my $s ('10.1.0.0/33', '999.1.1.1/24', 'nonsense/24', '2001:db8::/129', '10.1.0.0/xx') {
    &ok(defined(&validate_subnet($s)), "should REJECT '$s'");
}
# THE regression: the stock ipsec/save.cgi validates with `$2 <= 32`, so every IPv6
# subnet is rejected. StrongSwan is dual-stack; this must not be inherited.
&ok(!defined(&validate_subnet('2001:db8::/64')),
    "IPv6 /64 must be accepted -- the stock module's \$2 <= 32 check rejects it");
&ok(defined(&validate_subnet('2001:db8::/129')), "IPv6 /129 must still be rejected");

print "== Endpoint validation ==\n";
foreach my $e ('192.0.2.1', '2001:db8::1', 'vpn.example.com', '%any', '%defaultroute', '') {
    &ok(!defined(&validate_endpoint($e)), "should accept '$e'");
}
foreach my $e ('999.999.999.999', 'has space', 'bad_underscore!') {
    &ok(defined(&validate_endpoint($e)), "should REJECT '$e'");
}

print "== split_list ==\n";
&ok(join("|",&split_list("a, b ,c")) eq "a|b|c", "comma+space split");
&ok(join("|",&split_list("")) eq "", "empty -> empty list");
&ok(join("|",&split_list("10.1.0.0/16,10.2.0.0/16")) eq "10.1.0.0/16|10.2.0.0/16", "CIDR list");

print "== create_tunnel appends a readable conn ==\n";
my $p = "/tmp/rswan-ed.conf";
open(my $h,">",$p); print $h "config setup\n\nconn existing\n\tleft=1.1.1.1\n\tright=2.2.2.2\n"; close($h);
delete $WebminCore::FLC{$p};
$config{'ipsec_conf'} = $p;
my $t = { 'name'=>'new-tunnel', 'backend'=>'stroke', 'kind'=>'site', 'version'=>2,
  'local'=>{'addrs'=>'192.0.2.1','auths'=>[{'auth'=>'psk','id'=>'@hq','certs'=>[],'cacerts'=>[]}]},
  'remote'=>{'addrs'=>'198.51.100.1','auths'=>[{'auth'=>'psk','id'=>'@br','certs'=>[],'cacerts'=>[]}]},
  'children'=>[{'local_ts'=>['10.1.0.0/16'],'remote_ts'=>['10.2.0.0/16'],'mode'=>'tunnel',
                'esp_proposals'=>['aes256-sha256'],'strict'=>1,'start_action'=>'start'}],
  'proposals'=>['aes256-sha256-modp2048'], 'ike_strict'=>1, 'inherited'=>{}, 'unknown'=>{} };
&create_stroke_tunnel($t);
delete $WebminCore::FLC{$p};
my $out = do { local $/; open(my $r,"<",$p); my $x=<$r>; close($r); $x };
&ok($out =~ /^conn new-tunnel$/m, "conn header appended");
&ok($out =~ /conn existing\n\tleft=1\.1\.1\.1\n\tright=2\.2\.2\.2/, "existing conn untouched");
&ok($out =~ /\tesp=aes256-sha256!/, "strict esp gets trailing '!'");
&ok($out =~ /\tkeyexchange=ikev2/, "ikev2 written");
# emitted in a human order, not hash order: left before right, auto last
my ($li) = $out =~ /\A(.*?)\n\tleft=192/s; my ($ri) = $out =~ /\A(.*?)\n\tright=198/s;
&ok(length($li) < length($ri), "left= emitted before right= (stable human order)");
my ($ai) = $out =~ /\A(.*?)\n\tauto=start/s;
&ok(length($ai) > length($ri), "auto= emitted last");
# and it round-trips
my $conf = &get_stroke_config(); my ($s2) = grep { $_->{'name'} eq 'new-tunnel' } @$conf;
&ok($s2, "created conn re-parses");
my $t2 = &stroke_to_canonical($conf, $s2);
&ok($t2->{'local'}->{'addrs'} eq '192.0.2.1', "round-trip: local addr");
&ok($t2->{'children'}->[0]->{'strict'} == 1, "round-trip: strict flag");
&ok($t2->{'version'} == 2, "round-trip: version");

print "== delete_tunnel removes only its own lines ==\n";
&delete_stroke_tunnel($t2);
delete $WebminCore::FLC{$p};
my $out2 = do { local $/; open(my $r,"<",$p); my $x=<$r>; close($r); $x };
&ok($out2 !~ /new-tunnel/, "deleted conn gone");
&ok($out2 =~ /conn existing\n\tleft=1\.1\.1\.1/, "neighbour conn intact after delete");
&ok($out2 =~ /^config setup/m, "config setup intact after delete");

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
