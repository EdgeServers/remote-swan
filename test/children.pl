#!/usr/bin/perl
# test/children.pl -- N traffic-selector pairs per tunnel.
#
# The editor used to manage children[0] and nothing else, so a peer that keeps a separate
# Phase 2 per network pair (FortiGate does) could not be configured through the UI at all.
# The model and the swanctl writer always supported N children; this covers the path that
# now reaches them.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
my $fx="/tmp/rswan-kids"; system("rm","-rf",$fx); mkdir($fx); mkdir("$fx/conf.d");
$config{'swanctl_dir'} = $fx;
$config{'swanctl_conf'} = "$fx/swanctl.conf";
$config{'swanctl_addfile'} = "$fx/conf.d/remotswan.conf";
do './remotswan-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;

my ($pass,$fail)=(0,0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if($c){$pass++} else {$fail++; print "  FAIL: $m\n"}
         # Return the CONDITION, not $pass++ -- post-increment yields the OLD value, so
         # `&ok(...) or do {...}` fired on a PASSING assertion whenever $pass was still 0.
         return $c ? 1 : 0; }
sub is { my ($g,$w,$m)=@_; &ok(defined($g)&&$g eq $w,"$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }
sub slurp { my ($p)=@_; do { local $/; open(my $h,"<",$p); my $x=<$h>; close($h); $x } }
sub write_conf { my ($p,$c)=@_; open(my $h,">",$p) or die "$p: $!"; print $h $c; close($h);
                 delete $WebminCore::FLC{$p}; }

open(my $h,">","$fx/swanctl.conf"); print $h "include conf.d/*.conf\n"; close($h);

print "== four children, the FortiGate-style case this was built for ==\n";
# One local network, four remote hosts, each its own selector pair -- what a peer with a
# separate Phase 2 per host requires.
my @kids;
foreach my $r ('10.50.20.7/32', '10.50.10.11/32', '10.50.10.12/32', '10.50.10.13/32') {
    push(@kids, { 'name' => 'p'.(scalar(@kids)+1),
                  'local_ts' => [ '172.20.5.40/32' ], 'remote_ts' => [ $r ],
                  'mode' => 'tunnel', 'esp_proposals' => [ 'aes256-sha512' ],
                  'strict' => 1, 'start_action' => 'trap' });
}
my $t = { 'name'=>'multi', 'backend'=>'swanctl', 'kind'=>'site', 'version'=>2,
  'local'=>{'addrs'=>'198.51.100.20','auths'=>[{'auth'=>'psk','id'=>'@a','certs'=>[],'cacerts'=>[]}]},
  'remote'=>{'addrs'=>'203.0.113.10','auths'=>[{'auth'=>'psk','id'=>'@b','certs'=>[],'cacerts'=>[]}]},
  'children'=>\@kids,
  'proposals'=>['aes256-sha512-ecp521'], 'ike_strict'=>1,
  'pools'=>[], 'vips'=>[], 'inherited'=>{}, 'unknown'=>{} };
&create_swanctl_tunnel($t);
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};

my ($rt) = &list_swanctl_tunnels();
&ok($rt, "the four-child tunnel re-parses") or do { print slurp("$fx/conf.d/remotswan.conf"); exit 1 };
&is(scalar(@{$rt->{'children'}}), 4, "four children survive the round trip");
my %byname = map { $_->{'name'} => $_ } @{$rt->{'children'}};
&is(scalar(keys %byname), 4, "each child kept its own name");
&is($byname{'p1'}->{'remote_ts'}->[0], '10.50.20.7/32', "child p1 remote_ts");
&is($byname{'p4'}->{'remote_ts'}->[0], '10.50.10.13/32', "child p4 remote_ts");
&is($byname{'p3'}->{'local_ts'}->[0], '172.20.5.40/32', "child p3 local_ts");
&is($byname{'p2'}->{'start_action'}, 'trap', "per-child start_action");
&is($byname{'p2'}->{'esp_proposals'}->[0], 'aes256-sha512', "per-child esp_proposals");
&is($byname{'p2'}->{'strict'}, 1, "per-child strict flag");
my $out = slurp("$fx/conf.d/remotswan.conf");
my $o=($out=~tr/{/{/); my $c=($out=~tr/}/}/);
&is($o, $c, "braces balance with four children");

print "== editing one child leaves the others alone ==\n";
$rt->{'children'} = [ map { $byname{$_} } sort keys %byname ];
$byname{'p2'}->{'remote_ts'} = [ '10.50.10.99/32' ];
&save_swanctl_tunnel($rt);
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
my ($rt2) = &list_swanctl_tunnels();
my %b2 = map { $_->{'name'} => $_ } @{$rt2->{'children'}};
&is(scalar(@{$rt2->{'children'}}), 4, "still four children after editing one");
&is($b2{'p2'}->{'remote_ts'}->[0], '10.50.10.99/32', "the edited child changed");
&is($b2{'p1'}->{'remote_ts'}->[0], '10.50.20.7/32', "p1 untouched");
&is($b2{'p3'}->{'remote_ts'}->[0], '10.50.10.12/32', "p3 untouched");
&is($b2{'p4'}->{'remote_ts'}->[0], '10.50.10.13/32', "p4 untouched");

print "== per-child lifetimes are independent ==\n";
system("rm","-rf",$fx); mkdir($fx); mkdir("$fx/conf.d");
open($h,">","$fx/swanctl.conf"); print $h "include conf.d/*.conf\n"; close($h);
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
$t->{'children'} = [
  { 'name'=>'fast', 'local_ts'=>['10.0.0.0/24'], 'remote_ts'=>['10.1.0.0/24'],
    'mode'=>'tunnel', 'esp_proposals'=>[], 'strict'=>1, 'start_action'=>'start',
    'rekey_time'=>'20m' },
  { 'name'=>'slow', 'local_ts'=>['10.0.0.0/24'], 'remote_ts'=>['10.2.0.0/24'],
    'mode'=>'transport', 'esp_proposals'=>[], 'strict'=>1, 'start_action'=>'none',
    'rekey_time'=>'8h' } ];
&create_swanctl_tunnel($t);
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
my ($rt3) = &list_swanctl_tunnels();
my %b3 = map { $_->{'name'} => $_ } @{$rt3->{'children'}};
&is($b3{'fast'}->{'rekey_time'}, '20m', "child 'fast' keeps its own rekey time");
&is($b3{'slow'}->{'rekey_time'}, '8h', "child 'slow' keeps a different one");
&is($b3{'slow'}->{'mode'}, 'transport', "per-child mode");
&is($b3{'fast'}->{'mode'}, 'tunnel', "...independent of the other child's");

print "== stroke still refuses what ipsec.conf cannot express ==\n";
# ipsec.conf is one conn, one selector pair. The editor does not offer an add block on
# stroke, but the writer must refuse anyway -- a config could arrive by import or by hand.
$config{'backend'} = 'stroke';
do './stroke-backend.pl'; die $@ if $@;
my $st = { %$t, 'backend'=>'stroke' };
my $r = eval { &canonical_to_stroke($st) };
&ok($@ && !defined($r), "two children on a stroke conn must error, not silently drop one");
$st->{'children'} = [ $t->{'children'}->[0] ];
$r = eval { &canonical_to_stroke($st) };
&ok(!$@, "one child on stroke is fine: ".($@||''));

print "== a new child matches the file's own indentation ==\n";
# The module's promise is that it does not reshape a file it did not write. The grammar
# does not care about indentation (strongswan.conf(5): "Indentation is optional, you may
# use tabs or spaces") -- but a four-space file sprouting tab-indented lines because
# remotSwan added a child breaks that promise in spirit.
{
    my $f = "$fx/conf.d/spaced.conf";
    open(my $x, ">", $f); print $x <<'C'; close($x);
connections {
    sp {
        local_addrs = 198.51.100.20
        remote_addrs = 203.0.113.10
        local  { auth = psk }
        remote { auth = psk }
        children {
            one {
                local_ts = 10.0.0.0/24
                remote_ts = 10.1.0.0/24
            }
        }
    }
}
C
    delete $WebminCore::FLC{$f};
    my $save = $config{'swanctl_conf'};
    $config{'swanctl_conf'} = $f;
    my $tree = &get_swanctl_config();
    my $conn = &swanctl_find_conn($tree, 'sp');
    my $sp = &swanctl_to_canonical($tree, $conn);
    push(@{$sp->{'children'}}, { 'name'=>'two', 'local_ts'=>['10.0.0.0/24'],
                                 'remote_ts'=>['10.2.0.0/24'], 'mode'=>'tunnel',
                                 'esp_proposals'=>[], 'strict'=>1,
                                 'start_action'=>'none' });
    &save_swanctl_tunnel($sp);
    delete $WebminCore::FLC{$f};
    my $out = slurp($f);
    &ok($out !~ /\t/, "no TAB may appear in a space-indented file");
    &ok($out =~ /\n            two \{/,
        "the new child sits at the same depth as its sibling");
    &ok($out =~ /\n                remote_ts = 10\.2\.0\.0\/24/,
        "its settings match the sibling's depth too");
    # and it must still be readable
    my ($rt) = &list_swanctl_tunnels();
    &is(scalar(@{$rt->{'children'}}), 2, "both children re-parse");
    $config{'swanctl_conf'} = $save;
}

# ---------------------------------------------------------------------------
# Removing a pair must actually remove it.
#
# canonical_to_swanctl only emits settings for children that still exist, so a removed
# one is never visited by the settings loop and its section survived untouched: deleting
# a traffic selector pair looked like it worked and silently did nothing. The whole
# section has to be deleted outright.
# ---------------------------------------------------------------------------
{
    my $f = "$fx/conf.d/del.conf";
    &write_conf($f, <<'C');
connections {
    dl {
        local_addrs = 1.1.1.1
        children {
            dl {
                local_ts = 10.0.0.0/24
                remote_ts = 10.9.0.0/24
            }
            dl-2 {
                local_ts = 172.16.0.0/24
                remote_ts = 172.17.0.0/24
            }
            dl-3 {
                local_ts = 192.168.5.0/24
                remote_ts = 192.168.6.0/24
            }
        }
    }
}
C
    my $save = $config{'swanctl_conf'};
    $config{'swanctl_conf'} = $f;
    delete $WebminCore::FLC{$f};
    my ($t) = grep { $_->{'name'} eq 'dl' } &list_swanctl_tunnels();
    &is(scalar(@{$t->{'children'}}), 3, "three pairs to start with");

    # Drop the MIDDLE one -- an end-of-list removal could pass by accident.
    $t->{'children'} = [ grep { $_->{'name'} ne 'dl-2' } @{$t->{'children'}} ];
    &save_swanctl_tunnel($t);
    delete $WebminCore::FLC{$f};
    my $out = slurp($f);
    &ok($out !~ /dl-2/, "the removed pair is GONE from the file, not just from the model");
    &ok($out =~ /dl-3 \{/ && $out =~ /192\.168\.5\.0/,
        "...and the pair after it survived intact");
    &ok($out =~ /local_ts = 10\.0\.0\.0\/24/, "...as did the one before it");
    my ($rt) = grep { $_->{'name'} eq 'dl' } &list_swanctl_tunnels();
    &is(scalar(@{$rt->{'children'}}), 2, "two pairs re-parse");
    &ok($out =~ /local_addrs = 1\.1\.1\.1/, "the rest of the connection is untouched");
    $config{'swanctl_conf'} = $save;
}

# The same, but where the children live in INLINE braces. Deleting a nested inline section
# by line range would splice through the enclosing braces, so the writer has to de-inline
# first -- and a removal registers no changed SETTING, which is what made this easy to miss.
{
    my $f = "$fx/conf.d/delinline.conf";
    &write_conf($f, "connections {\n    il {\n        children {\n".
                    "            a { local_ts = 10.1.0.0/24 }\n".
                    "            b { local_ts = 10.2.0.0/24 }\n".
                    "        }\n    }\n}\n");
    my $save = $config{'swanctl_conf'};
    $config{'swanctl_conf'} = $f;
    delete $WebminCore::FLC{$f};
    my ($t) = grep { $_->{'name'} eq 'il' } &list_swanctl_tunnels();
    &is(scalar(@{$t->{'children'}}), 2, "two inline pairs parse");
    $t->{'children'} = [ grep { $_->{'name'} ne 'b' } @{$t->{'children'}} ];
    &save_swanctl_tunnel($t);
    delete $WebminCore::FLC{$f};
    my $out = slurp($f);
    my ($o, $c) = (scalar(() = $out =~ /\{/g), scalar(() = $out =~ /\}/g));
    &is($o, $c, "braces still balance after removing an inline pair");
    my ($rt) = grep { $_->{'name'} eq 'il' } &list_swanctl_tunnels();
    &is(scalar(@{$rt->{'children'}}), 1, "one pair left, and the file still parses");
    &is($rt->{'children'}->[0]->{'local_ts'}->[0], '10.1.0.0/24', "the right one survived");
    $config{'swanctl_conf'} = $save;
}

# ---------------------------------------------------------------------------
# The "add another pair" button, as shipped.
#
# It exists to let the user add as many pairs as they need, one click each. The round-trip
# MUST NOT depend on the browser honouring an HTML formaction=: authentic-theme's
# theme_ui_submit (authentic.pl:934) renders the visible control as type=button and hangs
# the caller's tags on THAT, and its JavaScript submits forms programmatically to
# form.action regardless. That was the first implementation and it saved the tunnel instead
# of adding a block. So the button is an ordinary submit and save_tunnel.cgi redraws.
# ---------------------------------------------------------------------------
{
    my $fm = &read_file_contents("./tunnel-form.pl");
    my $sv = &read_file_contents("./save_tunnel.cgi");
    my $ed = &read_file_contents("./edit_tunnel.cgi");

    &ok($fm =~ /ui_submit\(\$text\{'edit_netsadd'\}, "addkid"\)/,
        "the add button is a plain submit named addkid");
    # Comments may discuss formaction -- they explain why it is not used. No emitted
    # markup may contain it.
    &ok(!(grep { /formaction/ && !/^\s*#/ } split(/\n/, "$fm\n$ed\n$sv")),
        "...and no emitted markup relies on formaction");
    &ok($sv =~ /if \(\$in\{'addkid'\} \|\| defined\(\$delkid\)\).{0,600}show_tunnel_form\([^)]*1\);.{0,40}exit;/s,
        "save_tunnel.cgi redraws on either button and never falls through to the save");
    &ok($sv !~ /ts_\$\{i\}_del/,
        "the old delete CHECKBOX is gone -- it skipped the child but never removed it");
    # Ordering matters: the redraw must happen before the validation that would reject a
    # half-typed form the user is still building.
    &ok($sv =~ /\$in\{'addkid'\}.{0,400}exit;.{0,4000}save_ename/s,
        "...and does so BEFORE any field validation");

    # Redrawing from the POST is what makes the round-trip lossless. The defined() test in
    # fv() is the part that is easy to "simplify" away, and doing so silently unsets the
    # strict/mode/start radios on every newly added block.
    &ok($fm =~ /sub fv\b.{0,200}!defined\(\$in\{\$name\}\)/s,
        "fv() falls back on ABSENT, not merely on !\$repost");
    &ok($fm !~ /edit_netsadd.{0,80}ui_table_start/s,
        "edit_netsadd is the button label, no longer a blank block's heading");
    &ok($sv =~ /\$nkids = \$max_children if/ && $fm =~ /\$max_children if/,
        "both sides clamp nkids to \$max_children");
    # Both entry points must draw the same form, or they drift.
    &ok($ed =~ /require '\.\/tunnel-form\.pl'/ && $sv =~ /require '\.\/tunnel-form\.pl'/,
        "editor and save page share one renderer");

    # Actually REQUIRE it, the way the CGIs do. `perl -c` does not execute a runtime
    # require, so a library missing its trailing "1;" compiles clean and then dies with
    # "did not return a true value" on the first real page load. That shipped once.
    # What the INSTALLED theme actually emits for that button. This is the check that
    # would have caught the formaction attempt: authentic-theme renders the visible
    # control as type=button and forwards only form= to the real hidden submit, so a
    # formaction never reached anything that submits and the form saved instead of adding
    # a block. Skipped where the theme is not installed, since it is not ours to ship.
    my $theme = "/usr/share/webmin/authentic-theme/authentic.pl";
    if (-r $theme && -r "/usr/share/webmin/ui-lib.pl") {
        my $html = `perl -e '
            \$root="/usr/share/webmin"; push(\@INC,\$root);
            require "\$root/web-lib-funcs.pl"; require "\$root/ui-lib.pl";
            { no warnings "redefine";
              *main::get_button_style = sub { ("", "default", "") }; }
            { no warnings; do "\$root/authentic-theme/authentic.pl"; }
            print &theme_ui_submit("Add another pair", "addkid");' 2>/dev/null`;
        &ok($html =~ /type="submit"[^>]*name="addkid"/,
            "under authentic-theme the button still yields a REAL submit named addkid");
        &ok($html !~ /formaction/,
            "...and the theme is not being asked to honour a formaction");
        }
    else {
        print "  (skip: authentic-theme not installed)\n";
        }

    my $ok = eval { require './tunnel-form.pl'; 1 };
    &ok($ok, "tunnel-form.pl can actually be require'd".($ok ? "" : " -- $@"));
    &ok(defined(&show_tunnel_form), "...and defines show_tunnel_form()");
    &ok(defined(&fv) && defined(&fv_opt) && defined(&hl),
        "...and the field helpers it depends on");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
