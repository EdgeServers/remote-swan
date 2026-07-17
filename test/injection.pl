#!/usr/bin/perl
# test/injection.pl -- the up.cgi / down.cgi command-injection guard.
#
# The tunnel name from %in reaches `ipsec auto --up <name>` and
# `swanctl --initiate --child <name>`. quotemeta protects the SHELL, but would still hand
# an attacker-chosen argument to the daemon. The real guard is an ALLOW-LIST: the value
# must name a connection actually present in the parsed config.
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

my $p = "/tmp/rswan-inj.conf";
open(my $h,">",$p); print $h <<'C'; close($h);
config setup

conn %default
	keyexchange=ikev2

conn real-tunnel
	left=192.0.2.1
	right=198.51.100.1
	authby=secret
C
$config{'ipsec_conf'} = $p;

print "== A real tunnel is accepted ==\n";
my $got = eval { &valid_tunnel_name('real-tunnel') };
&ok(!$@ && $got eq 'real-tunnel', "legit name rejected: ".($@||''));

print "== Everything else is refused ==\n";
# Shell metacharacters, argument injection, traversal, and -- crucially -- names that
# are perfectly well-formed but simply are not configured.
my @evil = (
    'real-tunnel; rm -rf /',        'real-tunnel && id',       'real-tunnel | cat /etc/shadow',
    'real-tunnel`id`',              'real-tunnel$(id)',        "real-tunnel\nid",
    '$(id)',                        '`id`',                    '../../etc/passwd',
    '--help',                       '-x',                      '%default',
    'nonexistent',                  '',                        'real-tunnel ',
    ' real-tunnel',                 'REAL-TUNNEL',             'real-tunnel%00',
);
foreach my $e (@evil) {
    my $r = eval { &valid_tunnel_name($e) };
    my $d = $e; $d =~ s/\n/\\n/g;
    &ok($@ && !defined($r), "MUST REJECT '".$d."'");
}
&ok(!defined(eval { &valid_tunnel_name(undef) }), "MUST REJECT undef");

print "== '%default' is refused even though it IS in the file ==\n";
# It parses as a conn, but it is a defaults holder -- `ipsec auto --up %default` is
# meaningless and list_tunnels marks it kind=default.
my $r = eval { &valid_tunnel_name('%default') };
&ok($@ && !defined($r), "%default must not be usable as a tunnel name");

print "== The guard is an allow-list, not a blocklist ==\n";
# The point: a name can be entirely free of metacharacters and still be refused, because
# it is not in the config. A blocklist would have let this through.
$r = eval { &valid_tunnel_name('perfectly-innocent-name') };
&ok($@ && !defined($r),
    "a clean but unconfigured name must still be refused (allow-list, not sanitising)");

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
