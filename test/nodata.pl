#!/usr/bin/perl
# test/nodata.pl -- no real-world addresses or customer identifiers in tracked files.
#
# This module is developed against live customer tunnels, so real values are always within
# arm's reach when writing a fixture. One got committed: a test was built from a production
# swanctl --list-sas, carrying the peer's public gateway address, both IKE identities and an
# internal host, into a public repository. Nobody noticed until someone went looking.
#
# Sample material is already handled -- sample/ is gitignored and has never been committed.
# The gap was fixtures pasted INTO test files, which no ignore rule can catch. So: every
# address in a tracked file must be one that cannot belong to anybody.
#
#   RFC 5737   192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24   documentation
#   RFC 1918   10/8, 172.16/12, 192.168/16                     private
#   RFC 3927   169.254/16                                      link-local
#              127/8, 0.0.0.0, 255.x (masks)                    loopback and specials
#
# Anything else has to be named in %placeholder below, with a reason.
use lib "/home/desktop/projects/remotSwan/test/lib";
chdir("/home/desktop/projects/remotSwan");

my ($pass, $fail) = (0, 0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if ($c) { $pass++ } else { $fail++; print "  FAIL: $m\n" }
         return $c; }

# Addresses that are conventional stand-ins rather than anyone's infrastructure. Deliberately
# a short list: every entry is a standing invitation to add "just one more real one".
my %placeholder = (
	'1.1.1.1' => 'generic peer A in editor/save fixtures',
	'2.2.2.2' => 'generic peer B',
	'3.3.3.3' => 'generic peer C',
	'4.4.4.4' => 'generic peer D',
	'5.6.7.8' => 'strongSwan manual example',
	'1.2.3.4' => 'strongSwan manual example',
	'8.8.8.8' => 'well-known resolver, used as a DNS example',
	'8.8.4.4' => 'well-known resolver, used as a DNS example',
	'9.9.9.9' => 'well-known resolver, used as a DNS example',
	'999.1.1.1' => 'deliberately invalid, for validation tests',
	'999.999.999.999' => 'deliberately invalid, for validation tests',
);

sub reserved
{
my ($ip) = @_;
return 1 if ($ip =~ /^(10|127|0)\./);
return 1 if ($ip =~ /^192\.168\./);
return 1 if ($ip =~ /^169\.254\./);
return 1 if ($ip =~ /^172\.(1[6-9]|2[0-9]|3[01])\./);
return 1 if ($ip =~ /^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
# 255.x is a netmask or broadcast, never a host on anyone's network.
return 1 if ($ip =~ /^255\./);
return 0;
}

my @tracked = grep { $_ && !m{^dist/} } split(/\n/, `git ls-files`);
&ok(scalar(@tracked) > 20, "found the tracked files to scan (".scalar(@tracked).")");

print "== every address in a tracked file is reserved, or a named placeholder ==\n";
my %bad;
foreach my $f (@tracked) {
	next if (!-f $f || -B $f);
	open(my $fh, "<", $f) || next;
	while (my $l = <$fh>) {
		foreach my $ip ($l =~ /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g) {
			next if (&reserved($ip) || $placeholder{$ip});
			push(@{$bad{$ip}}, "$f:$.");
			}
		}
	close($fh);
	}
foreach my $ip (sort keys %bad) {
	print "  FAIL: $ip is neither reserved nor a declared placeholder -- ".
	      join(", ", @{$bad{$ip}}[0 .. ($#{$bad{$ip}} > 2 ? 2 : $#{$bad{$ip}})])."\n";
	$fail++;
	}
$pass++ if (!%bad);

print "== no customer identifiers ==\n";
# The specific values that leaked, so a revert of the scrub cannot pass quietly.
my $all = join("\n", map { -f $_ && !-B $_ ? `cat "\$_" 2>/dev/null` : "" } ());
foreach my $term ('example', 'dropp\.sl', '41\.223\.132\.146', '18\.139\.87\.130') {
	my $hits = `git grep -lEi '$term' -- . ':!dist' ':!test/nodata.pl' 2>/dev/null`;
	&ok($hits eq '', "no tracked file mentions /$term/".($hits ? " -- $hits" : ""));
	}

print "\n== $pass passed, $fail failed ==\n";
exit($fail ? 1 : 0);
