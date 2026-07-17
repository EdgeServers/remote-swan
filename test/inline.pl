#!/usr/bin/perl
# test/inline.pl -- editing a tunnel whose sections are written in inline-brace form.
#
# "Values must be terminated by a newline" (strongswan.conf(5)), so a valid inline section
# is empty or holds ONE setting: local { auth = psk }. The parser reads that correctly.
# The WRITER could not touch it -- the member shares its physical line with the braces, so
# a line splice destroyed them. This is the round-trip regression test for that.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
my $fx="/tmp/rswan-inline"; system("rm","-rf",$fx); mkdir($fx); mkdir("$fx/conf.d");
$config{'swanctl_dir'} = $fx;
$config{'swanctl_conf'} = "$fx/swanctl.conf";
$config{'swanctl_addfile'} = "$fx/conf.d/remotswan.conf";
do './remotswan-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;

my ($pass,$fail)=(0,0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if($c){$pass++} else {$fail++; print "  FAIL: $m\n"} return $c ? 1 : 0; }
sub is { my ($g,$w,$m)=@_; &ok(defined($g)&&$g eq $w,"$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }
sub slurp { my ($p)=@_; do { local $/; open(my $h,"<",$p); my $x=<$h>; close($h); $x } }

# A hand-written config using the compact inline form throughout -- exactly what someone
# who likes terse files would write, and every section here is legal (<=1 setting inline).
my $SRC = <<'C';
# hand-written, compact style
connections {
    net {
        local_addrs = 198.51.100.20
        remote_addrs = 203.0.113.10
        version = 2
        local { auth = psk }
        remote { auth = psk }
        children {
            a { local_ts = 10.1.0.0/24 }
        }
    }
}
C

sub reset_src { my $f="$fx/conf.d/remotswan.conf"; open(my $h,">",$f); print $h $SRC; close($h);
                delete $WebminCore::FLC{$f};
                open($h,">","$fx/swanctl.conf"); print $h "include conf.d/*.conf\n"; close($h);
                return $f; }

print "== the inline source parses correctly (read is per-spec) ==\n";
my $f = &reset_src();
my ($t0) = &list_swanctl_tunnels();
&ok($t0, "inline config parses") or exit 1;
&is($t0->{'local'}->{'auths'}->[0]->{'auth'}, 'psk', "inline local auth read");
&is($t0->{'children'}->[0]->{'local_ts'}->[0], '10.1.0.0/24', "inline child local_ts read");

print "== editing a value INSIDE an inline section (the bug) ==\n";
$f = &reset_src();
{
    my $tree = &get_swanctl_config();
    my $c = &swanctl_find_conn($tree, 'net');
    my $t = &swanctl_to_canonical($tree, $c);
    # change the remote endpoint -- unrelated to the inline sections, but the save must
    # not corrupt local{}/remote{}/children.a{} in passing
    $t->{'remote'}->{'addrs'} = '203.0.113.99';
    &save_swanctl_tunnel($t);
    delete $WebminCore::FLC{$f};
    my $out = slurp($f);
    my $o=($out=~tr/{/{/); my $c2=($out=~tr/}/}/);
    &is($o, $c2, "braces still balance");
    # the specific corruption: a setting sharing a line with a brace, e.g.
    # "auth = psk }" or "} id = @a". Check line by line so newlines cannot fool the match.
    my @bad = grep { /\S\s*\{.*=/ || /=.*\}\s*\S/ || /^\s*\}\s*\S/ }
                   grep { !/^\s*#/ } split(/\n/, $out);
    &ok(!@bad, "no setting glued to a brace (offending: @bad)");
    # re-parse and check EVERYTHING survived
    my ($rt) = &list_swanctl_tunnels();
    &ok($rt, "re-parses after the edit") or do { print "  file:\n$out\n"; };
    &is($rt->{'remote'}->{'addrs'}, '203.0.113.99', "the edited value took");
    &is($rt->{'local'}->{'auths'}->[0]->{'auth'}, 'psk', "inline local auth SURVIVED");
    &is($rt->{'remote'}->{'auths'}->[0]->{'auth'}, 'psk', "inline remote auth SURVIVED");
    &is($rt->{'children'}->[0]->{'local_ts'}->[0], '10.1.0.0/24', "inline child ts SURVIVED");
}

print "== ADDING a member to an inline section ==\n";
$f = &reset_src();
{
    my $tree = &get_swanctl_config();
    my $c = &swanctl_find_conn($tree, 'net');
    my $t = &swanctl_to_canonical($tree, $c);
    # give the local side an identity -- local{} currently has only auth, so this must
    # add a second member to a section written inline
    $t->{'local'}->{'auths'}->[0]->{'id'} = '@moon';
    &save_swanctl_tunnel($t);
    delete $WebminCore::FLC{$f};
    my $out = slurp($f);
    &is(($out=~tr/{/{/), ($out=~tr/}/}/), "braces balance after adding a member");
    my ($rt) = &list_swanctl_tunnels();
    &ok($rt, "re-parses") or do { print "  file:\n$out\n"; };
    &is($rt->{'local'}->{'auths'}->[0]->{'auth'}, 'psk', "auth still there");
    &is($rt->{'local'}->{'auths'}->[0]->{'id'}, '@moon', "the added id is readable");
}

print "== inline is expanded, not tab-mangled, and matches the file's indent ==\n";
$f = &reset_src();
{
    my $tree = &get_swanctl_config();
    my $c = &swanctl_find_conn($tree, 'net');
    my $t = &swanctl_to_canonical($tree, $c);
    $t->{'remote'}->{'addrs'} = '203.0.113.99';
    &save_swanctl_tunnel($t);
    delete $WebminCore::FLC{$f};
    my $out = slurp($f);
    &ok($out !~ /\t/, "no TAB introduced into the 4-space file");
    &ok($out =~ /\n        local \{\n            auth = psk\n        \}/,
        "local{} expanded to multi-line at the right depth");
}

print "== a NO-OP save leaves an inline file byte-identical ==\n";
$f = &reset_src();
{
    my $before = slurp($f);
    my $tree = &get_swanctl_config();
    my $c = &swanctl_find_conn($tree, 'net');
    my $t = &swanctl_to_canonical($tree, $c);
    my $r = &save_swanctl_tunnel($t);        # nothing changed
    &is($r, 0, "no-op save reports no change");
    delete $WebminCore::FLC{$f};
    &is(slurp($f), $before, "inline file BYTE-IDENTICAL after a no-op save (not reformatted)");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
