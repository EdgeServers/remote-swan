#!/usr/bin/perl
# test/addfile.pl -- swanctl_addfile must stay inside the AppArmor-permitted tree.
#
# AppArmor confines swanctl to /etc/swanctl/**. Pointed elsewhere, remotSwan would write
# the file, report success, and charon would silently never load it -- with swanctl
# reporting only the misleading "failed to open config file".
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
do './remotswan-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;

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

print "== inside /etc/swanctl is accepted ==\n";
foreach my $f ('/etc/swanctl/conf.d/remotswan.conf', '/etc/swanctl/swanctl.conf',
               '/etc/swanctl/conf.d/deep/nested.conf') {
    &ok(!defined(&check_swanctl_addfile($f, '/etc/swanctl')), "should accept '$f'");
}

print "== outside is refused ==\n";
foreach my $f ('/tmp/remotswan.conf', '/etc/remotswan.conf', '/root/x.conf',
               '/etc/swanctl-evil/x.conf',        # prefix-match trap: NOT under /etc/swanctl/
               '/etc/swanctl/../tmp/x.conf',      # traversal out
               '/etc/swanctl/../../tmp/x.conf',
               '/etc/ipsec.d/x.conf') {
    &ok(defined(&check_swanctl_addfile($f, '/etc/swanctl')), "should REFUSE '$f'");
}

print "== relative paths refused ==\n";
foreach my $f ('conf.d/x.conf', 'x.conf', '') {
    &ok(defined(&check_swanctl_addfile($f, '/etc/swanctl')), "should REFUSE relative '$f'");
}

print "== the prefix-match trap specifically ==\n";
# A naive `index($f, $dir) == 0` accepts /etc/swanctl-evil/x.conf, which is NOT inside
# /etc/swanctl/ at all.
&ok(defined(&check_swanctl_addfile('/etc/swanctl-evil/x.conf', '/etc/swanctl')),
    "/etc/swanctl-evil must not pass as /etc/swanctl");
&ok(defined(&check_swanctl_addfile('/etc/swanctlfoo', '/etc/swanctl')),
    "/etc/swanctlfoo must not pass as /etc/swanctl");

print "== canonicalisation ==\n";
&ok(!defined(&check_swanctl_addfile('/etc/swanctl//conf.d//x.conf', '/etc/swanctl')),
    "double slashes collapse");
&ok(!defined(&check_swanctl_addfile('/etc/swanctl/./conf.d/x.conf', '/etc/swanctl')),
    "'.' components collapse");
&ok(!defined(&check_swanctl_addfile('/etc/swanctl/conf.d/../x.conf', '/etc/swanctl')),
    "'..' that stays inside is fine");
&ok(defined(&check_swanctl_addfile('/etc/swanctl/conf.d/../../x.conf', '/etc/swanctl')),
    "'..' that escapes is refused");

print "== swanctl_addfile() errors rather than returning a bad path ==\n";
$config{'swanctl_addfile'} = '/tmp/evil.conf';
$config{'swanctl_dir'} = '/etc/swanctl';
my $r = eval { &swanctl_addfile() };
&ok($@ && !defined($r), "swanctl_addfile must die on an out-of-tree setting");
$config{'swanctl_addfile'} = '/etc/swanctl/conf.d/remotswan.conf';
$r = eval { &swanctl_addfile() };
&ok(!$@ && $r eq '/etc/swanctl/conf.d/remotswan.conf', "and return the good one: ".($@||''));

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
