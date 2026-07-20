#!/usr/bin/perl
# test/sauptime.pl -- how long an SA has been up, as the Live connections page shows it.
#
# The uptime is in the daemon's output and used to be thrown away: swanctl puts it on its
# own line under the SA ("established 12s ago"), ipsec status puts it inline in the state
# line ("ESTABLISHED 5 minutes ago"). Two shapes, one parser -- so both are pinned here,
# with the real command output, or the next format change silently empties the column.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
do './remotswan-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;
do './stroke-backend.pl'; die $@ if $@;
do './traffic-lib.pl'; die $@ if $@;

my ($pass, $fail) = (0, 0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if ($c) { $pass++ } else { $fail++; print "  FAIL: $m\n" }
         return $c; }
sub is { my ($g, $w, $m) = @_;
         &ok(defined($g) && $g eq $w, "$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }

print "== parse_ago reads both backends' spellings ==\n";
&is(&parse_ago('12s'), 12, "swanctl seconds");
&is(&parse_ago('3600s'), 3600, "swanctl, an hour of them");
&is(&parse_ago('5 minutes'), 300, "ipsec status, words");
&is(&parse_ago('1 minute'), 60, "singular");
&is(&parse_ago('2 hours'), 7200, "hours");
&is(&parse_ago('3 days'), 259200, "days");
&ok(!defined(&parse_ago('')), "nothing yields undef, not 0");
&ok(!defined(&parse_ago('a while')), "...and so does something unrecognised");

print "\n== fmt_age shows two units, never more ==\n";
&is(&fmt_age(0), "0s", "just established");
&is(&fmt_age(45), "45s", "seconds");
&is(&fmt_age(125), "2m 5s", "minutes and seconds");
&is(&fmt_age(3725), "1h 2m", "hours and minutes -- seconds dropped");
&is(&fmt_age(950400), "11d 0h", "days and hours");
&is(&fmt_age(undef), "-", "an unknown age is a dash, NOT 0s");

print "\n== swanctl --list-sas ==\n";
{
    # Real output shape, including the counter and address lines in between.
    my $out = <<'SAS';
hq_branch: #152, ESTABLISHED, IKEv2, 9d1f7a_i* 33bc21_r
  local  'hq.example.com' @ 192.0.2.20[4500]
  remote '203.0.113.10' @ 203.0.113.10[4500]
  AES_CBC-256/HMAC_SHA2_512_256/PRF_HMAC_SHA2_512/ECP_521
  established 3725s ago, rekeying in 9549s
  hq_branch: #2, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_512_256
    installed 125s ago, rekeying in 3357s, expires in 3948s
    in  c8b1c1e9,      4096 bytes,    32 packets
    out cd0e0e0f,      2048 bytes,    16 packets
    local  192.0.2.20/32
    remote 10.50.20.7/32
SAS
    { no warnings 'redefine'; *backquote_command = sub { $out }; }
    $? = 0;
    my @sas = &swanctl_list_sas();
    &is(scalar(@sas), 2, "an IKE SA and its child");
    &is($sas[0]->{'state'}, 'ESTABLISHED', "phase 1 state");
    &is($sas[0]->{'age'}, 3725, "the IKE SA's age comes off its 'established' line");
    &is($sas[1]->{'state'}, 'INSTALLED', "phase 2 state");
    &is($sas[1]->{'age'}, 125, "the child's age comes off its 'installed' line");
    &ok($sas[0]->{'age'} != $sas[1]->{'age'},
        "the two are not confused for each other -- different lines, different SAs");
    &is($sas[1]->{'bytes_in'}, 4096, "counters still parse alongside");
    &is(&fmt_age($sas[0]->{'age'}), "1h 2m", "and it formats for the page");
}

print "\n== ipsec status (stroke) ==\n";
{
    my $out = <<'STAT';
Security Associations (1 up, 0 connecting):
     net-net[1]: ESTABLISHED 5 minutes ago, 1.2.3.4[moon]...5.6.7.8[sun]
     net-net{1}: INSTALLED, TUNNEL, ESP SPIs: c1234567_i c7654321_o
STAT
    { no warnings 'redefine'; *backquote_command = sub { $out }; }
    $? = 0;
    my @sas = &stroke_list_sas();
    &is(scalar(@sas), 2, "an IKE SA and its child");
    &is($sas[0]->{'age'}, 300, "the age is read out of the inline state line");
    &ok(!defined($sas[1]->{'age'}),
        "a child with no age reported stays undef, so it renders as a dash");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail ? 1 : 0);
