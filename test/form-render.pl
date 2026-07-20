#!/usr/bin/perl
# test/form-render.pl -- actually RENDER the tunnel editor form.
#
# Everything else about this form is checked by reading its source. That is not enough:
# `perl -c` does not execute a runtime require(), and it cannot tell whether a sub is
# called with arguments it can survive. Two failures shipped that way -- a library missing
# its trailing "1;", and a button whose round-trip was never exercised -- and both would
# have been caught by simply calling show_tunnel_form() once.
#
# So this stubs the ui_* layer (explicitly, NOT with an AUTOLOAD catch-all, so a call to a
# function that does not exist still dies the way it would in Webmin) and renders the form
# in every mode: new and existing, swanctl and stroke, plain and repost.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access, %in);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
my $fx = "/tmp/rswan-form"; system("rm", "-rf", $fx); mkdir($fx); mkdir("$fx/conf.d");
$config{'swanctl_dir'} = $fx;
$config{'swanctl_conf'} = "$fx/swanctl.conf";
$config{'swanctl_addfile'} = "$fx/conf.d/remotswan.conf";
$access{$_} = 2 foreach (qw(tunnels secrets apply up raw sysinfo logs));

# The ui_* stubs and browser_post() live in their own file, shared with test/save-path.pl.
do "./test/lib/formstubs.pl"; die $@ if $@;
our %FIELD;

do './remotswan-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;
# The daemon is not running under test, and tunnel_status_link would shell out.
{ no warnings 'redefine'; *is_running = sub { 0 }; }

my ($pass, $fail) = (0, 0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if ($c) { $pass++ } else { $fail++; print "  FAIL: $m\n" }
         return $c; }
sub is { my ($got, $want, $m) = @_;
         &ok(defined($got) && $got eq $want, "$m: got '".(defined($got)?$got:'undef')."' want '$want'"); }

# render(...) -- call the renderer and hand back everything it printed.
sub render
{
my ($t, $new, $backend, $repost) = @_;
$OUT = "";
my $buf = "";
{
  open(my $old, ">&", \*STDOUT); close(STDOUT);
  open(STDOUT, ">", \$buf) or die "capture: $!";
  my $died = !eval { &show_tunnel_form($t, $new, $backend, $repost); 1 };
  my $err = $@;
  close(STDOUT); open(STDOUT, ">&", $old); close($old);
  die $err if $died;
}
return $OUT.$buf;
}

require './tunnel-form.pl';

print "== a new tunnel renders ==\n";
{
    %in = ();
    my $out = eval { &render(&new_tunnel_defaults('swanctl'), 1, 'swanctl', 0) };
    &ok(!$@, "render did not die".($@ ? " -- $@" : ""));
    &ok($out =~ /\[header\]/ && $out =~ /\[footer\]/, "header and footer are emitted");
    &ok($out =~ /\[form action=save_tunnel\.cgi\]/, "the form posts to save_tunnel.cgi");
    &ok($out =~ /\[tabs sel=general\]/, "a plain render opens on the General tab");
    &ok($out =~ /\[submit addkid:/, "the add-another-pair button is present");
    &ok($out =~ /\[hidden nkids=1\]/, "one block, no spare -- the button replaced it");
    # undef is legitimate for a ui_opt_textbox -- it is what "use the default" means, and
    # for the dpd select, whose first option is ''. It is NOT legitimate for a radio pair:
    # there it selects neither button, posts nothing, and silently flips the setting.
    my @bad = ($out =~ /\[((?:yn|radio) [a-z0-9_]+)=\0undef\]/g);
    &ok(!@bad, "no radio or textbox is handed undef (@bad)");
}

print "\n== an EXISTING tunnel: which fields would a browser actually submit ==\n";
{
    # The case that was never covered, and the one that was broken: editing a tunnel that
    # already exists. The Name box is deliberately disabled (the name is fixed at creation),
    # so it is NOT submitted -- and save_tunnel.cgi has to cope with that.
    %in = ();
    %FIELD = ();
    my $t = &new_tunnel_defaults('swanctl');
    $t->{'name'} = 'existing';
    $t->{'children'}->[0]->{'local_ts'} = [ '10.0.0.0/24' ];
    $t->{'children'}->[0]->{'remote_ts'} = [ '10.9.0.0/24' ];
    $t->{'children'}->[0]->{'name'} = 'existing';
    my $out = eval { &render($t, 0, 'swanctl', 0) };
    &ok(!$@, "render did not die".($@ ? " -- $@" : ""));

    &ok($FIELD{'name'}, "the name field was rendered");
    &is($FIELD{'name'}->{'disabled'}, 1, "...and is disabled, because the name is fixed");
    my %post = &browser_post();
    &ok(!exists($post{'name'}),
        "so a browser submits NO name at all -- not an empty one, absent");
    &is($post{'old'}, 'existing',
        "...and the hidden 'old' field is what carries the name instead");

    # Everything a writer is meant to be able to change must actually reach the save page.
    foreach my $f (qw(kind version local_addrs remote_addrs proposals ike_strict
                      ts_0_local ts_0_remote ts_0_mode ts_0_strict)) {
        &ok(exists($post{$f}), "an editable field is submitted: $f");
        }

    # And no OTHER field may be silently dropped by being disabled -- that is this whole
    # bug class. Only 'name' has a reason to be.
    my @dis = sort grep { $FIELD{$_}->{'disabled'} } keys %FIELD;
    &ok(scalar(@dis) == 1 && $dis[0] eq 'name',
        "name is the ONLY disabled field for a writer (disabled: @dis)");
}

print "\n== the add-pair round-trip ==\n";
{
    # Exactly what the browser posts when the button is clicked on a fresh 1-block form.
    %in = ('addkid' => 1, 'new' => 1, 'old' => '', 'name' => 'newvpn',
           'kind' => 'site', 'version' => 1, 'mobike' => 0,
           'local_addrs' => '1.1.1.1', 'remote_addrs' => '2.2.2.2',
           'local_auth' => 'psk', 'ike_strict' => 0, 'psk' => 'typed-secret',
           'proposals' => 'aes256-sha256-modp2048',
           'dpd_delay' => '45s', 'dpd_delay_def' => '',
           'rekey_time' => '', 'rekey_time_def' => 1,
           'nkids' => 1,
           'ts_0_local' => '10.0.0.0/24', 'ts_0_remote' => '10.9.0.0/24',
           'ts_0_strict' => 1, 'ts_0_mode' => 'tunnel', 'ts_0_start' => 'start',
           'ts_0_dpd' => '', 'ts_0_name_def' => 1);
    my $out = eval { &render(&new_tunnel_defaults('swanctl'), 1, 'swanctl', 1) };
    &ok(!$@, "repost render did not die".($@ ? " -- $@" : ""));
    &ok($out =~ /\[hidden nkids=2\]/, "the click added exactly one block");
    &ok($out =~ /\[tabs sel=phase2\]/, "and lands on the tab holding it");

    # Nothing typed may be lost, on any tab.
    &ok($out =~ /\[text name=newvpn\]/,          "General: the typed name survived");
    &ok($out =~ /\[radio kind=site\]/,           "General: kind survived");
    &ok($out =~ /\[sel version=1\]/,             "General: IKEv1 survived (0 is a real value)");
    &ok($out =~ /\[opt dpd_delay=45s\]/,         "General: an off-default opt textbox survived");
    &ok($out =~ /\[text local_addrs=1\.1\.1\.1\]/, "Phase 1: local address survived");
    &ok($out =~ /\[yn ike_strict=0\]/,           "Phase 1: a No radio survived as 0, not undef");
    &ok($out =~ /\[pass psk=typed-secret\]/,     "Phase 1: the typed PSK survived");
    &ok($out =~ /\[sel mobike=0\]/,              "Advanced: No survived and did not read as Default");
    &ok($out =~ /\[text ts_0_local=10\.0\.0\.0\/24\]/, "Phase 2: block 0 selectors survived");

    # The ticked "use default" box must win over the stale textbox value beside it.
    &ok($out =~ /\[opt rekey_time=\0undef\]/, "a ticked default box renders as default");

    # The NEW block must come up with real defaults, not undef -- an undef through
    # ui_yesno_radio selects neither radio, posts nothing, and silently flips strict to no.
    &ok($out =~ /\[yn ts_1_strict=1\]/,   "the new block defaults to strict=yes");
    &ok($out =~ /\[sel ts_1_mode=tunnel\]/, "the new block defaults to mode=tunnel");
    &ok($out =~ /\[sel ts_1_start=start\]/, "the new block defaults to start (it was asked for)");
    &ok($out =~ /\[text ts_1_local=\]/,   "the new block's selectors are empty, not undef");
    my @bad = ($out =~ /\[((?:yn|radio) [a-z0-9_]+)=\0undef\]/g);
    &ok(!@bad, "no radio or textbox is handed undef across the round-trip (@bad)");
}

print "\n== clicking add many times ==\n";
{
    %in = ('addkid' => 1, 'new' => 1, 'nkids' => 7, 'ts_0_local' => '10.0.0.0/24');
    my $out = eval { &render(&new_tunnel_defaults('swanctl'), 1, 'swanctl', 1) };
    &ok(!$@, "render did not die".($@ ? " -- $@" : ""));
    &ok($out =~ /\[hidden nkids=8\]/, "seven clicks give eight blocks");
    &ok($out =~ /\[text ts_7_local=\]/, "the eighth block exists and is blank");
    &ok($out =~ /\[text ts_0_local=10\.0\.0\.0\/24\]/, "and the first is untouched");

    # nkids is form input driving a render loop. It must not be trusted unbounded.
    %in = ('addkid' => 1, 'new' => 1, 'nkids' => 100000);
    $out = eval { &render(&new_tunnel_defaults('swanctl'), 1, 'swanctl', 1) };
    &ok(!$@, "an absurd nkids does not die".($@ ? " -- $@" : ""));
    &ok($out =~ /\[hidden nkids=$max_children\]/, "...it is clamped to \$max_children");
    &ok($out !~ /\[submit addkid:/, "...and the button is withdrawn at the ceiling");
}

print "\n== the stroke backend cannot do this at all ==\n";
{
    %in = ();
    my $t = &new_tunnel_defaults('stroke');
    my $out = eval { &render($t, 1, 'stroke', 0) };
    &ok(!$@, "render did not die".($@ ? " -- $@" : ""));
    &ok($out !~ /\[submit addkid:/, "no add button -- ipsec.conf is one pair per conn");
    &ok($out =~ /\[alert /, "and the reason is stated on the page");
    &ok($out =~ /\[hidden nkids=1\]/, "exactly one block");

    # Even a forged repost must not produce a second block on stroke.
    %in = ('addkid' => 1, 'new' => 1, 'nkids' => 5);
    $out = eval { &render(&new_tunnel_defaults('stroke'), 1, 'stroke', 1) };
    &ok(!$@, "a forged repost does not die".($@ ? " -- $@" : ""));
    &ok($out =~ /\[hidden nkids=1\]/, "...and still yields one block");
}

print "\n== a read-only user ==\n";
{
    %in = ();
    local $access{'tunnels'} = 1;
    my $out = eval { &render(&new_tunnel_defaults('swanctl'), 1, 'swanctl', 0) };
    &ok(!$@, "render did not die".($@ ? " -- $@" : ""));
    &ok($out !~ /\[submit addkid:/, "no add button without write access");
    &ok($out !~ /position:absolute;left:-9999px/, "and no hidden enter-to-save submit");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail ? 1 : 0);
