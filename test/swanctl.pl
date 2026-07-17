#!/usr/bin/perl
# test/swanctl.pl -- Phase 4: swanctl backend read + write, against fixtures.
# No swanctl install needed: the grammar is shared with strongswan.conf, and only the
# live daemon calls require the package.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
# Load ONLY the backend, exactly as remotswan-lib's load_backend() does. Loading
# swanctl-parse-lib.pl by hand here would hide a missing dependency in the backend --
# which is precisely what it did until the swanctl backend first ran for real.
do './swanctl-backend.pl';   die $@ if $@;
defined(&parse_swanctl) or die "FAIL: swanctl-backend.pl does not pull in its own\n".
    "      syntax layer; it would die the moment the backend is used for real\n";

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
sub is { my ($g,$w,$m)=@_; &ok(defined($g)&&$g eq $w, "$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }
my $fx="/tmp/rswan-sw"; mkdir($fx);
# swanctl_addfile() refuses any add-file outside swanctl_dir, because AppArmor confines
# swanctl to reading its own tree. The fixture tree therefore has to BE swanctl_dir --
# pointing swanctl_dir at /etc/swanctl while writing fixtures to /tmp would (correctly)
# be refused.
$config{'swanctl_dir'} = $fx;
sub fixture { my ($n,$c)=@_; my $p="$fx/$n"; open(my $h,">",$p); print $h $c; close($h);
              delete $WebminCore::FLC{$p}; return $p; }
sub slurp { my ($p)=@_; do { local $/; open(my $h,"<",$p); my $x=<$h>; close($h); $x } }

my $CONF = <<'CONF';
# swanctl.conf - hand tuned, keep these comments
connections {

    # The main site-to-site link. Reviewed 2024-11-03.
    net-net {
        local_addrs  = 192.0.2.1
        remote_addrs = 198.51.100.1
        version = 2
        proposals = aes256-sha256-modp2048
        rekey_time = 4h
        local {
            auth = psk
            id = @moon.example.org
        }
        remote {
            auth = psk
            id = @sun.example.org
        }
        children {
            net-net {
                local_ts  = 10.1.0.0/16
                remote_ts = 10.2.0.0/16
                esp_proposals = aes256-sha256
                start_action = start
            }
        }
        # remotSwan does not model this:
        if_id_out = 42
        mysterious_setting = keepme
    }

    # Road warriors, two auth rounds: cert then EAP.
    rw {
        local_addrs = 192.0.2.1
        pools = rw_pool
        local-1 {
            auth = pubkey
            certs = hqCert.pem
        }
        remote-1 {
            auth = eap-mschapv2
            eap_id = %any
        }
        children {
            rw {
                local_ts = 0.0.0.0/0
            }
        }
    }
}
pools {
    rw_pool {
        addrs = 10.9.0.0/24
    }
}
CONF

print "== Read: site-to-site ==\n";
$config{'swanctl_conf'} = &fixture("swanctl.conf", $CONF);
my @t = &list_swanctl_tunnels();
&is(scalar(@t), 2, "tunnel count");
my ($n) = grep { $_->{'name'} eq 'net-net' } @t;
&ok($n, "net-net found") or exit 1;
&is($n->{'kind'}, 'site', "kind");
&is($n->{'version'}, '2', "version");
&is($n->{'local'}->{'addrs'}, '192.0.2.1', "local_addrs");
&is($n->{'remote'}->{'addrs'}, '198.51.100.1', "remote_addrs");
&is($n->{'local'}->{'auths'}->[0]->{'auth'}, 'psk', "local auth");
&is($n->{'local'}->{'auths'}->[0]->{'id'}, '@moon.example.org', "local id");
&is(scalar(@{$n->{'children'}}), 1, "one child");
&is($n->{'children'}->[0]->{'local_ts'}->[0], '10.1.0.0/16', "local_ts");
&is($n->{'children'}->[0]->{'start_action'}, 'start', "start_action");
&is($n->{'rekey_time'}, '4h', "rekey_time kept verbatim (no normalising to seconds)");
&is($n->{'children'}->[0]->{'strict'}, 1, "swanctl proposals are strict by default");
&is($n->{'unknown'}->{'mysterious_setting'}, 'keepme', "unmodelled setting captured");
&ok(!exists($n->{'unknown'}->{'local_addrs'}), "modelled setting not in unknown");

print "== Read: road warrior with 2 auth rounds ==\n";
my ($rw) = grep { $_->{'name'} eq 'rw' } @t;
&ok($rw, "rw found") or exit 1;
&is($rw->{'kind'}, 'roadwarrior', "no remote_addrs + pools -> roadwarrior");
&is($rw->{'local'}->{'auths'}->[0]->{'auth'}, 'pubkey', "local-1 auth");
&is($rw->{'local'}->{'auths'}->[0]->{'certs'}->[0], 'hqCert.pem', "local-1 certs");
&is($rw->{'remote'}->{'auths'}->[0]->{'auth'}, 'eap-mschapv2', "remote-1 auth");
&is($rw->{'pools'}->[0], 'rw_pool', "pools");

print "== Auth round ORDER (local-10 must not sort before local-2) ==\n";
$config{'swanctl_conf'} = &fixture("order.conf", <<'C');
connections {
    a {
        local-1 { auth = pubkey }
        local-2 { auth = eap-mschapv2 }
        local-10 { auth = xauth }
    }
}
C
my ($o) = &list_swanctl_tunnels();
&is(scalar(@{$o->{'local'}->{'auths'}}), 3, "three rounds");
&is($o->{'local'}->{'auths'}->[0]->{'auth'}, 'pubkey', "round 1");
&is($o->{'local'}->{'auths'}->[1]->{'auth'}, 'eap-mschapv2', "round 2 (not local-10)");
&is($o->{'local'}->{'auths'}->[2]->{'auth'}, 'xauth', "round 10 last");

print "== ':' reference inheritance (the feature the plan said didn't exist) ==\n";
$config{'swanctl_conf'} = &fixture("refs.conf", <<'C');
conn-defaults {
    version = 2
    proposals = aes256-sha256-modp2048
}
connections {
    a : conn-defaults {
        local_addrs = 1.1.1.1
        remote_addrs = 2.2.2.2
    }
    b : conn-defaults {
        local_addrs = 3.3.3.3
        remote_addrs = 4.4.4.4
        version = 1
    }
}
C
@t = &list_swanctl_tunnels();
my ($a) = grep { $_->{'name'} eq 'a' } @t;
my ($b) = grep { $_->{'name'} eq 'b' } @t;
&is($a->{'version'}, '2', "inherited version via ':'");
&is($a->{'inherited'}->{'version'}, 'conn-defaults', "inheritance source tracked");
&is($a->{'proposals'}->[0], 'aes256-sha256-modp2048', "inherited proposals");
&is($b->{'version'}, '1', "own value overrides the reference");
&ok(!exists($b->{'inherited'}->{'version'}), "overridden key not marked inherited");

print "== Write: splice only, comments survive ==\n";
my $p = &fixture("w.conf", $CONF);
$config{'swanctl_conf'} = $p;
{
    my $tree = &get_swanctl_config();
    my $c = &swanctl_find_conn($tree, 'net-net');
    my $t2 = &swanctl_to_canonical($tree, $c);
    $t2->{'remote'}->{'addrs'} = '198.51.100.99';
    &save_swanctl_tunnel($t2);
    my @before = split(/\n/, $CONF, -1);
    my @after  = split(/\n/, &slurp($p), -1);
    &is(scalar(@after), scalar(@before), "line count unchanged");
    my @d = grep { $before[$_] ne $after[$_] } (0..$#before);
    &is(scalar(@d), 1, "exactly one line changed");
    &ok($after[$d[0]] =~ /remote_addrs\s*=\s*198\.51\.100\.99/, "new value written");
    my $s = &slurp($p);
    &ok($s =~ /# swanctl\.conf - hand tuned, keep these comments/, "header comment intact");
    &ok($s =~ /# The main site-to-site link\. Reviewed 2024-11-03\./, "mid-file comment intact");
    &ok($s =~ /mysterious_setting = keepme/, "unmodelled setting untouched");
    &ok($s =~ /if_id_out = 42/, "second unmodelled setting untouched");
    &ok($s =~ /rw_pool/ && $s =~ /addrs = 10\.9\.0\.0\/24/, "pools section untouched");
}

print "== Write: no-change save is a true no-op ==\n";
{
    my $p2 = &fixture("noop.conf", $CONF);
    $config{'swanctl_conf'} = $p2;
    my $tree = &get_swanctl_config();
    my $c = &swanctl_find_conn($tree, 'net-net');
    my $t3 = &swanctl_to_canonical($tree, $c);
    my $r = &save_swanctl_tunnel($t3);
    &is($r, 0, "save reports no changes");
    &is(&slurp($p2), $CONF, "file BYTE-IDENTICAL after no-change save");
}

print "== Write: inherited values not materialised ==\n";
{
    my $REFS = <<'C';
conn-defaults {
    version = 2
}
connections {
    a : conn-defaults {
        local_addrs = 1.1.1.1
        remote_addrs = 2.2.2.2
    }
}
C
    my $p3 = &fixture("refw.conf", $REFS);
    $config{'swanctl_conf'} = $p3;
    my $tree = &get_swanctl_config();
    my $c = &swanctl_find_conn($tree, 'a');
    my $t4 = &swanctl_to_canonical($tree, $c);
    $t4->{'remote'}->{'addrs'} = '9.9.9.9';
    &save_swanctl_tunnel($t4);
    my $s = &slurp($p3);
    my ($conn) = $s =~ /(?s)a : conn-defaults \{(.*?)\n    \}/;
    &ok($conn !~ /version/,
        "inherited 'version' must NOT be copied into the conn (would detach it from the reference)");
    &ok($s =~ /a : conn-defaults/, "the ':' reference itself preserved");
}

print "== Create: a new conn must be structurally VALID ==\n";
# The first version of create_swanctl_tunnel built the conn by N incremental
# create_node() calls. create_node did not stamp line numbers on the node it made, so
# adding a setting to a just-created section spliced at its undef 'eline' -- i.e. line 0,
# the top of the file, outside every brace. Exit status 0, file silently corrupt. It is
# now rendered and spliced ONCE, and this is the guard.
{
    my $main = &fixture("cmain.conf", "connections {\n}\n");
    my $add  = "$fx/cadd.conf";
    unlink($add);
    $config{'swanctl_conf'} = $main;
    $config{'swanctl_addfile'} = $add;
    my $t = { 'name'=>'newconn', 'backend'=>'swanctl', 'kind'=>'site', 'version'=>2,
      'local'=>{'addrs'=>'192.0.2.1','auths'=>[{'auth'=>'psk','id'=>'\@hq','certs'=>[],'cacerts'=>[]}]},
      'remote'=>{'addrs'=>'198.51.100.5','auths'=>[{'auth'=>'psk','id'=>'\@br','certs'=>[],'cacerts'=>[]}]},
      'children'=>[{'name'=>'newconn','local_ts'=>['10.1.0.0/16'],'remote_ts'=>['10.2.0.0/16'],
                    'mode'=>'tunnel','esp_proposals'=>['aes256-sha256'],'strict'=>1,
                    'start_action'=>'start'}],
      'proposals'=>['aes256-sha256-modp2048'], 'ike_strict'=>1, 'rekey_time'=>'4h',
      'pools'=>[], 'vips'=>[], 'inherited'=>{}, 'unknown'=>{} };
    &create_swanctl_tunnel($t);
    my $out = &slurp($add);

    # Braces must balance, and nothing may precede the opening 'connections {'.
    my $opens = ($out =~ tr/{/{/); my $closes = ($out =~ tr/}/}/);
    &is($opens, $closes, "braces balance");
    my @l = grep { /\S/ && !/^\s*#/ } split(/\n/, $out);
    &ok($l[0] =~ /^connections \{/, "first non-comment line must be 'connections {', got '".($l[0]//'')."'");
    &ok($out !~ /^\s*\w+\s*=/m || $out !~ /\A[^{]*=/s, "no setting before the first brace");

    # It must re-parse to exactly what we asked for.
    delete $WebminCore::FLC{$add};
    $config{'swanctl_conf'} = $add;
    my ($rt) = &list_swanctl_tunnels();
    &ok($rt, "created conn re-parses") or print "  file was:\n$out\n";
    &is($rt->{'name'}, 'newconn', "round-trip name");
    &is($rt->{'local'}->{'addrs'}, '192.0.2.1', "round-trip local_addrs");
    &is($rt->{'remote'}->{'addrs'}, '198.51.100.5', "round-trip remote_addrs");
    &is($rt->{'local'}->{'auths'}->[0]->{'auth'}, 'psk', "round-trip local auth");
    &is($rt->{'local'}->{'auths'}->[0]->{'id'}, '\@hq', "round-trip local id");
    &is($rt->{'children'}->[0]->{'local_ts'}->[0], '10.1.0.0/16', "round-trip local_ts");
    &is($rt->{'children'}->[0]->{'start_action'}, 'start', "round-trip start_action");
    &is($rt->{'rekey_time'}, '4h', "round-trip rekey_time");
    &is($rt->{'version'}, '2', "round-trip version");
    # every setting must sit at the right depth
    &ok($out =~ /\n\tnewconn \{/, "conn nested one level inside connections");
    &ok($out =~ /\n\t\tlocal \{/, "local{} nested inside the conn");
    &ok($out =~ /\n\t\t\tauth = psk/, "auth nested inside local{}");
    &ok($out =~ /\n\t\t\t\tlocal_ts = 10\.1\.0\.0\/16/, "local_ts nested inside children.<child>");
}

print "== Save: adding a MISSING subsection (exercises create_node line stamping) ==\n";
# save_swanctl_tunnel() reaches create_node() when the UI sets something whose section
# does not exist yet -- e.g. a second auth round on a conn that only has `local`. If
# create_node does not stamp line numbers on what it makes, the next insert into that
# fresh section splices at its undef eline (line 0) and scatters the file.
{
    my $p = &fixture("addsect.conf", <<'C');
connections {
    a {
        local_addrs = 1.1.1.1
        remote_addrs = 2.2.2.2
        local {
            auth = psk
        }
    }
}
C
    $config{'swanctl_conf'} = $p;
    my $tree = &get_swanctl_config();
    my $c = &swanctl_find_conn($tree, 'a');
    my $t = &swanctl_to_canonical($tree, $c);
    # a remote{} section does not exist at all -- the writer must create it, then put
    # two settings inside it
    $t->{'remote'}->{'auths'} = [ { 'auth'=>'pubkey', 'id'=>'\@peer',
                                    'certs'=>[], 'cacerts'=>[] } ];
    &save_swanctl_tunnel($t);
    my $out = &slurp($p);
    my $opens = ($out =~ tr/{/{/); my $closes = ($out =~ tr/}/}/);
    &is($opens, $closes, "braces still balance after creating a section");
    my @l = grep { /\S/ } split(/\n/, $out);
    &ok($l[0] =~ /^connections \{/, "file still starts with 'connections {', got '".($l[0]//'')."'");

    delete $WebminCore::FLC{$p};
    my ($rt) = &list_swanctl_tunnels();
    &ok($rt, "re-parses after adding a section") or print "  file:\n$out\n";
    &is($rt->{'remote'}->{'auths'}->[0]->{'auth'}, 'pubkey', "new remote{} auth round readable");
    &is($rt->{'remote'}->{'auths'}->[0]->{'id'}, '\@peer', "new remote{} id readable");
    &is($rt->{'local'}->{'auths'}->[0]->{'auth'}, 'psk', "existing local{} untouched");
    &is($rt->{'local'}->{'addrs'}, '1.1.1.1', "existing settings untouched");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
