#!/usr/bin/perl
# test/pools.pl -- address pools (swanctl only).
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
do './remotswan-lib.pl'; die $@ if $@;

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
my $fx="/tmp/rswan-pools"; system("rm","-rf",$fx); mkdir($fx); mkdir("$fx/conf.d");
sub slurp { my ($p)=@_; do { local $/; open(my $h,"<",$p); my $x=<$h>; close($h); $x } }

print "== pools are swanctl-only ==\n";
# ipsec.conf has NO pools section: rightsourceip= is inline on the conn, and %poolname
# refers to a pool held in an external database. So there is nothing to manage on stroke,
# and the UI must say so rather than show an empty list.
$config{'backend'} = 'stroke';
&ok(!&pools_supported(), "pools_supported() must be false on stroke");
# Assign to a list, don't scalar() the call: `return ( )` yields undef in scalar
# context while `return @rv` yields the count, so scalar(&f()) tests the return
# STYLE rather than the result.
my @none = &list_pools();
&is(scalar(@none), 0, "list_pools returns nothing on stroke");
my $r = eval { &create_pool({ 'name'=>'x', 'addrs'=>'10.9.0.0/24' }) };
&ok($@, "create_pool must refuse on the stroke backend");

$config{'backend'} = 'swanctl';
$config{'swanctl_dir'} = $fx;
$config{'swanctl_conf'} = "$fx/swanctl.conf";
$config{'swanctl_addfile'} = "$fx/conf.d/remotswan.conf";
do './swanctl-backend.pl'; die $@ if $@;
&ok(&pools_supported(), "pools_supported() must be true on swanctl");

print "== addrs accepts BOTH a CIDR and a from-to range ==\n";
# swanctl.conf(5): "Accepts a single CIDR subnet ... or an address range (<from>-<to>)".
# validate_subnet only knows the first form, so a legal range would be rejected as a bad
# subnet if the pool used it directly.
foreach my $a ('10.9.0.0/24', '192.168.50.0/24', '2001:db8:1::/64',
               '10.9.0.10-10.9.0.99', '192.168.1.5-192.168.1.250',
               '2001:db8::1-2001:db8::ff') {
    &ok(!defined(&validate_pool_addrs($a)), "should accept '$a': ".(&validate_pool_addrs($a)//''));
}
foreach my $a ('', 'nonsense', '10.9.0.0/33', '999.1.1.1/24',
               '10.9.0.10-', '-10.9.0.99', '10.9.0.10-nonsense',
               '10.9.0.10-2001:db8::1') {          # mixed families
    &ok(defined(&validate_pool_addrs($a)), "should REFUSE '$a'");
}

print "== create / read / round-trip ==\n";
open(my $h,">","$fx/swanctl.conf"); print $h "include conf.d/*.conf\n"; close($h);
&create_pool({ 'name'=>'rw_pool', 'addrs'=>'10.9.0.0/24',
               'attrs'=>{ 'dns'=>'8.8.8.8, 8.8.4.4', 'netmask'=>'255.255.255.0' } });
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
my @p = &list_pools();
&is(scalar(@p), 1, "one pool");
&is($p[0]->{'name'}, 'rw_pool', "name");
&is($p[0]->{'addrs'}, '10.9.0.0/24', "addrs");
&is($p[0]->{'attrs'}->{'dns'}, '8.8.8.8, 8.8.4.4', "dns attribute round-trips");
&is($p[0]->{'attrs'}->{'netmask'}, '255.255.255.0', "netmask attribute");
my $out = &slurp("$fx/conf.d/remotswan.conf");
&ok($out =~ /pools \{/, "pools section created");
&ok($out =~ /\n\t\trw_pool \{|\n\trw_pool \{/, "pool nested inside pools{}");
my $opens = ($out =~ tr/{/{/); my $closes = ($out =~ tr/}/}/);
&is($opens, $closes, "braces balance");

print "== an unmodelled attribute survives a save ==\n";
# "<attr> can be a numerical identifier" -- the editor has no field for those, and must
# leave them alone rather than delete what it does not understand.
{
    my $f = "$fx/conf.d/remotswan.conf";
    my $c = &slurp($f);
    $c =~ s/(\n\t\taddrs = 10\.9\.0\.0\/24)/$1\n\t\t28674 = customvalue/;
    open(my $x,">",$f); print $x $c; close($x);
    delete $WebminCore::FLC{$f};
    my ($pp) = &list_pools();
    &is($pp->{'attrs'}->{'28674'}, 'customvalue', "numeric attribute is read");
    # save via the CGI's path: only @pool_attr_types are touched
    $pp->{'attrs'}->{'dns'} = '1.1.1.1';
    &save_pool($pp);
    delete $WebminCore::FLC{$f};
    my $after = &slurp($f);
    &ok($after =~ /28674 = customvalue/,
        "an attribute with no UI field must survive the save");
    &ok($after =~ /dns = 1\.1\.1\.1/, "the edited attribute was written");
}

print "== pool_users / deleting an in-use pool ==\n";
{
    my $f = "$fx/conf.d/remotswan.conf";
    my $c = &slurp($f);
    $c .= "connections {\n\trw {\n\t\tlocal_addrs = 1.1.1.1\n\t\tpools = rw_pool\n\t}\n}\n";
    open(my $x,">",$f); print $x $c; close($x);
    delete $WebminCore::FLC{$f};
    my @u = &pool_users('rw_pool');
    &is(scalar(@u), 1, "pool_users finds the connection using it");
    &is($u[0], 'rw', "...by name");
    my @nu = &pool_users('nosuchpool');
    &is(scalar(@nu), 0, "an unused pool has no users");
}

print "== name validation ==\n";
foreach my $n ('rw_pool', 'pool1', 'a.b-c') {
    &ok(eval { &valid_pool_name($n) }, "should accept '$n'");
}
foreach my $n ('', '_leading', '-leading', 'has space', 'has{brace', 'a"b', 'x#y', '.dot') {
    &ok(!eval { &valid_pool_name($n) }, "should REFUSE '$n'");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
