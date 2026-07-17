#!/usr/bin/perl
# test/integration.pl -- Phase 2 acceptance: drive the dispatch layer exactly as
# index.cgi does, against a hand-written two-conn ipsec.conf.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);

my $p = "/tmp/rswan-int.conf";
open(my $h, ">", $p); print $h <<'CONF'; close($h);
config setup

conn %default
	keyexchange=ikev2
	ikelifetime=4h

conn hq-branch
	left=192.0.2.1
	leftid=@hq.example.com
	leftsubnet=10.1.0.0/16
	right=198.51.100.5
	rightid=@branch.example.com
	rightsubnet=10.2.0.0/16
	authby=secret
	auto=start

conn mobile
	left=192.0.2.1
	leftcert=hqCert.pem
	leftauth=pubkey
	right=%any
	rightauth=eap-mschapv2
	rightsourceip=10.9.0.0/24
	auto=add
CONF
$config{'ipsec_conf'} = $p;
$config{'backend'} = 'stroke';      # pin: swanctl isn't installed here anyway

do './stroke-backend.pl'; die $@ if $@;
do './remotswan-lib.pl';  die $@ if $@;

printf("%-12s %-14s %-32s %-16s %-32s %-16s %s\n",
       "NAME","TYPE","LOCAL","LOCAL NETS","REMOTE","REMOTE NETS","AUTH");
print "-" x 140, "\n";
my $n = 0;
foreach my $t (&list_tunnels()) {
    next if ($t->{'kind'} eq 'default');
    $n++;
    my $strip = sub { my $s=shift; $s =~ s/<[^>]+>//g; return $s; };
    printf("%-12s %-14s %-32s %-16s %-32s %-16s %s\n",
        $t->{'name'}, $text{'kind_'.$t->{'kind'}},
        $strip->(&tunnel_summary($t,'local')),  $strip->(&tunnel_ts($t,'local_ts')),
        $strip->(&tunnel_summary($t,'remote')), $strip->(&tunnel_ts($t,'remote_ts')),
        $strip->(&tunnel_auth_label($t)));
}
print "\n$n tunnel(s) listed via the dispatch layer (conn %default correctly excluded)\n";
