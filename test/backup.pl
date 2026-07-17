#!/usr/bin/perl
# test/backup.pl -- a Webmin backup must not become a key-exfiltration channel.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
my $root = "/tmp/rswan-certs";
$config{'swanctl_dir'} = $root;
$config{'swanctl_conf'} = "$root/swanctl.conf";
$config{'strongswan_conf'} = "/etc/strongswan.conf";
system("mkdir","-p","$root/conf.d");
open(my $h,">","$root/swanctl.conf"); print $h "connections {\n}\n"; close($h);
do './remotswan-lib.pl'; die $@ if $@;
do './backup_config.pl'; die $@ if $@;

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

print "== backup_config.pl loads its own dependency ==\n";
&ok(defined(&cert_root), "cert-lib.pl must be pulled in by backup_config.pl itself");
&ok(%cert_private_dirs, "%cert_private_dirs must be populated");

print "== private keys are EXCLUDED by default ==\n";
$config{'backup_private'} = 0;
my @f = &backup_config_files();
&ok(@f, "some files are backed up");
foreach my $d (qw(private rsa ecdsa pkcs8 pkcs12 bliss)) {
    &ok(!grep({ $_ eq "$root/$d" } @f),
        "a default backup must NOT include the $d directory");
}
# but the config and public certs must be there, or a restore gives you a VPN
# that cannot authenticate
&ok(grep({ $_ eq "$root/swanctl.conf" } @f), "swanctl.conf is backed up");

print "== opting in includes them ==\n";
$config{'backup_private'} = 1;
my @f2 = &backup_config_files();
my $got = grep { $_ eq "$root/private" } @f2;
&ok($got || !-d "$root/private", "with backup_private=1, private/ is included when it exists");

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
