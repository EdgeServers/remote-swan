#!/usr/bin/perl
# test/demo-gen.pl
#   <swanctl_dir> <addfile> <local-id> <remote-id> <laddr> <raddr> <lnet> <rnet> <psk> [--fresh-conf]
#
# Generates ONE end of the live-demo tunnel through remotSwan's own writers -- the same
# create_swanctl_tunnel / create_swanctl_secret the UI uses. So the demo proves the module's
# generated config establishes on a real daemon and shows up in the dashboard, not that a
# hand-written config does.
#
# --fresh-conf rewrites swanctl.conf to `include conf.d/*.conf` (the isolated peer side, in
# its own /etc/netns tree). Omit it for the HOST side, whose real /etc/swanctl/swanctl.conf
# must be left untouched -- it already includes conf.d, and the module only adds a file
# there.

use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);

my ($dir, $addfile, $lid, $rid, $laddr, $raddr, $lnet, $rnet, $psk, $fresh) = @ARGV;
$dir && $addfile && $psk
	or die "usage: demo-gen.pl <dir> <addfile> <lid> <rid> <laddr> <raddr> <lnet> <rnet> <psk> [--fresh-conf]\n";

system("mkdir", "-p", "$dir/conf.d") == 0 || die "mkdir $dir/conf.d: $?\n";
$config{'backend'} = 'swanctl';
$config{'swanctl_dir'} = $dir;
$config{'swanctl_conf'} = "$dir/swanctl.conf";
$config{'swanctl_addfile'} = $addfile;

do './remotswan-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;

if (defined($fresh) && $fresh eq '--fresh-conf') {
	open(my $fh, ">", "$dir/swanctl.conf") || die "$dir/swanctl.conf: $!\n";
	print $fh "# generated for the remotSwan live demo\ninclude conf.d/*.conf\n";
	close($fh);
	}
# Start the add-file clean so a re-run does not stack duplicate blocks.
unlink($addfile);

my $t = {
	'name' => 'demo', 'backend' => 'swanctl', 'kind' => 'site', 'version' => 2,
	'local'  => { 'addrs' => $laddr,
		      'auths' => [ { 'auth' => 'psk', 'id' => $lid,
				     'certs' => [], 'cacerts' => [] } ] },
	'remote' => { 'addrs' => $raddr,
		      'auths' => [ { 'auth' => 'psk', 'id' => $rid,
				     'certs' => [], 'cacerts' => [] } ] },
	'children' => [ { 'name' => 'demo', 'local_ts' => [ $lnet ], 'remote_ts' => [ $rnet ],
			  'mode' => 'tunnel',
			  'esp_proposals' => [ 'aes256-sha256-modp2048' ],
			  'strict' => 1, 'start_action' => 'none' } ],
	'proposals' => [ 'aes256-sha256-modp2048' ], 'ike_strict' => 1,
	'rekey_time' => '1h', 'pools' => [ ], 'vips' => [ ],
	'inherited' => { }, 'unknown' => { },
	};
&create_swanctl_tunnel($t);
&create_swanctl_secret({ 'type' => 'psk', 'ids' => [ $lid, $rid ],
			 'secret' => '"'.$psk.'"' });

print "wrote $addfile\n";
