#!/usr/bin/perl
# test/netns-gen.pl <netns> <local-ip> <remote-ip> <local-net> <remote-net> <psk>
#
# Generates one end of the Phase 9 tunnel THROUGH remotSwan's own writers, into that
# namespace's config tree. Hand-writing the swanctl.conf here would make the whole test
# worthless: the point is to prove that what remotSwan emits establishes a real tunnel
# and carries real packets, not that a config I wrote by hand does.
#
# Config goes to /etc/netns/<ns>/swanctl/, which `ip netns exec <ns>` bind-mounts over
# /etc/swanctl (ip-netns(8): "creating a mount namespace and bind mounting all of the per
# network namespace configure files into their traditional location in /etc"). That means
# charon and swanctl see it at the real /etc/swanctl path, which is what their AppArmor
# profiles permit -- so no profile has to be weakened for the test.

use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);

my ($ns, $laddr, $raddr, $lnet, $rnet, $psk) = @ARGV;
@ARGV == 6 || die "usage: netns-gen.pl <ns> <local-ip> <remote-ip> <local-net> <remote-net> <psk>\n";

my $root = "/etc/netns/$ns/swanctl";
system("mkdir", "-p", "$root/conf.d") == 0 || die "mkdir $root/conf.d: $?\n";

$config{'backend'} = 'swanctl';
$config{'swanctl_dir'} = $root;
$config{'swanctl_conf'} = "$root/swanctl.conf";
$config{'swanctl_addfile'} = "$root/conf.d/remotswan.conf";

do './remotswan-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;

# The main swanctl.conf just pulls in conf.d, exactly as the shipped one does.
open(my $fh, ">", "$root/swanctl.conf") || die "$root/swanctl.conf: $!\n";
print $fh "# generated for the remotSwan netns test\ninclude conf.d/*.conf\n";
close($fh);
unlink("$root/conf.d/remotswan.conf");

# Build the canonical tunnel the way save_tunnel.cgi does, then let remotSwan write it.
my $t = {
	'name' => 'net-net',
	'backend' => 'swanctl',
	'kind' => 'site',
	'version' => 2,
	'local'  => { 'addrs' => $laddr,
		      'auths' => [ { 'auth' => 'psk', 'id' => "\@$ns.example.org",
				     'certs' => [], 'cacerts' => [] } ] },
	'remote' => { 'addrs' => $raddr,
		      'auths' => [ { 'auth' => 'psk',
				     'id' => "\@".($ns eq 'moon' ? 'sun' : 'moon').".example.org",
				     'certs' => [], 'cacerts' => [] } ] },
	'children' => [ { 'name' => 'net-net',
			  'local_ts' => [ $lnet ], 'remote_ts' => [ $rnet ],
			  'mode' => 'tunnel',
			  # No DH group here: the form says "No PFS", and a group in the
			  # ESP proposals IS PFS. This is the pairing the help page warns
			  # about, so the test proves it rather than asserting it.
			  'esp_proposals' => [ $ENV{'RSWAN_ESP'} || 'aes256-sha256-modp2048' ],
			  'strict' => 1,
			  # 'trap' would wait for traffic; the moon side initiates
			  # explicitly in the script so the test is deterministic.
			  'start_action' => 'none' } ],
	'proposals' => [ $ENV{'RSWAN_IKE'} || 'aes256-sha256-modp2048' ],
	'ike_strict' => 1,
	'rekey_time' => $ENV{'RSWAN_REKEY'} || '4h',
	'pools' => [ ], 'vips' => [ ],
	'inherited' => { }, 'unknown' => { },
	};
&create_swanctl_tunnel($t);

# ...and the PSK, likewise through remotSwan's writer.
my $s = { 'type' => 'psk',
	  'ids' => [ '@moon.example.org', '@sun.example.org' ],
	  'secret' => '"'.$psk.'"' };
&create_swanctl_secret($s);

print "generated $root/conf.d/remotswan.conf\n";
