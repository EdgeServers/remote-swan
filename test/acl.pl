# Guard the bug that 283 green assertions missed: if %access is empty, the module
# renders a backend banner and then refuses to do anything at all.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
$config{'backend'}='stroke';
do './stroke-backend.pl'; do './remotswan-lib.pl';
my $ok = 0;
printf("%-22s %s\n", "access{tunnels}", $access{'tunnels'} // '(undef)');
printf("%-22s %s\n", "access{secrets}", $access{'secrets'} // '(undef)');
printf("%-22s %s\n", "access{raw}", $access{'raw'} // '(undef)');
die "FAIL: %access not populated -- index.cgi would drop the tunnel list and\n".
    "      save_tunnel.cgi would refuse every save\n" if (!defined($access{'tunnels'}));
die "FAIL: tunnels ACL should default to 2 (edit)\n" if ($access{'tunnels'} != 2);
# secrets=2 is deliberate (5e29f26) -- it grants the Secrets menu and the cleartext PSK
# reveal, which was hidden from everyone including root when this defaulted to 0. The
# reasoning and the trade-off are recorded in test/secrets.pl, which pins the whole
# defaultacl set; this only checks the fallback actually reached %access.
die "FAIL: secrets should default to 2 (edit) -- see test/secrets.pl\n"
	if ($access{'secrets'} != 2);
die "FAIL: raw config editor must default to off\n" if ($access{'raw'} != 0);
print "OK: %access populated from defaultacl (secrets=2 by design, raw denied)\n";
