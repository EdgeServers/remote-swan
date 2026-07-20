#!/usr/bin/perl
# test/save-path.pl -- render the editor, submit it the way a browser would, and RUN the
# save CGI for real.
#
# Every other test in this directory is library-level: it calls &save_tunnel() or
# &save_pool() directly with a hand-built hash. That leaves the save CGIs themselves --
# where all the form parsing, validation and defaulting lives -- completely uncovered, and
# it is where the bugs have actually been:
#
#   * "saving an existing tunnel is impossible". The editor renders the Name box disabled
#     (the name is fixed at creation), browsers do not submit disabled inputs, and
#     save_tunnel.cgi read $in{'name'} anyway -- so every edit-and-save died with
#     save_ename. It was broken from the first commit and no test could see it, because no
#     test ever built %in from what the form would REALLY submit.
#   * The identical bug in save_pool.cgi.
#
# So this test closes the loop: render the form, ask browser_post() what a browser would
# send for exactly that render (disabled fields omitted, unchecked boxes omitted), and feed
# that to the CGI. The renderer and the save path are checked against each other rather
# than each against a hand-written fixture that agrees with neither.
#
# The CGIs are run for real -- only their I/O edges are stubbed -- and in a forked child,
# so the add-pair and remove-pair branches, which redraw the form and exit() rather than
# saving, can be driven too. Assertions therefore read state back from disk.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
use POSIX ();
our (%config, %text, %access, %in, %FIELD);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
my $fx = "/tmp/rswan-save"; system("rm", "-rf", $fx); mkdir($fx); mkdir("$fx/conf.d");
$config{'swanctl_dir'} = $fx;
$config{'swanctl_conf'} = "$fx/swanctl.conf";
$config{'swanctl_addfile'} = "$fx/conf.d/remotswan.conf";
# Reading starts at swanctl_conf and follows include directives, so the addfile is only
# visible if something includes it -- exactly as a real /etc/swanctl/swanctl.conf does.
open(my $sc, ">", "$fx/swanctl.conf") or die "seed: $!";
print $sc "include conf.d/*.conf\n";
close($sc);

my ($pass, $fail) = (0, 0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if ($c) { $pass++ } else { $fail++; print "  FAIL: $m\n" }
         return $c; }
sub is { my ($got, $want, $m) = @_;
         &ok(defined($got) && $got eq $want,
             "$m: got '".(defined($got) ? $got : 'undef')."' want '$want'"); }

# ---------------------------------------------------------------------------
# The CGI's I/O edges. Everything else in the CGI runs for real.
# ---------------------------------------------------------------------------
our $REDIRECTED;
{
  no strict 'refs'; no warnings 'redefine';
  *{"main::ReadParse"}     = sub { };              # %in is pre-populated
  *{"main::error_setup"}   = sub { };
  *{"main::redirect"}      = sub { $REDIRECTED = $_[0]; };
  *{"main::webmin_log"}    = sub { };
  *{"main::check_writable"}= sub { };
  *{"main::apply_config"}  = sub { undef };
  *{"main::is_running"}    = sub { 0 };
  *{"main::generate_psk"}  = sub { "generated-key" };
}

# The ui_* stubs and browser_post(), shared with test/form-render.pl.
do "./test/lib/formstubs.pl"; die $@ if $@;

do './remotswan-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;
require './tunnel-form.pl';

# AFTER the library: remotswan-lib.pl assigns %access = &get_module_acl() as it loads, so
# granting rights before this point silently wipes them.
$access{$_} = 2 foreach (qw(tunnels pools secrets apply up raw sysinfo logs));

# tunnels() / pool() -- read back from disk.
# The file-lines cache has to be dropped first or a read after a write returns the stale
# copy, exactly as test/children.pl does around save_swanctl_tunnel().
sub uncache { delete $WebminCore::FLC{$_} foreach (keys %WebminCore::FLC); }
sub tunnel  { my ($n) = @_; &uncache();
              my ($t) = grep { $_->{'name'} eq $n } &list_swanctl_tunnels(); return $t; }
sub pool    { my ($n) = @_; &uncache(); return &get_pool($n); }

# run_cgi(file) -- execute a save CGI against the current %in.
# Returns the error message it died with, or undef if it completed.
#
# Forked, because the CGI can legitimately call exit(): the add-pair and remove-pair
# branches redraw the form and exit rather than saving, and running those in-process would
# end the test run. The child does the real work -- config writes land on disk exactly as
# they would in Webmin -- and reports back through a file, since nothing in memory
# survives. Anything the parent needs to assert on must therefore be read from disk.
sub run_cgi
{
my ($cgi) = @_;
$REDIRECTED = undef;
my $errf = "/tmp/rswan-save-err.$$";
unlink("$errf.redir");
unlink($errf);
my $pid = fork();
defined($pid) || die "fork: $!";
if (!$pid) {
	my $out = "";
	close(STDOUT); open(STDOUT, ">", \$out);
	my $ok = eval { do "./$cgi"; die $@ if $@; 1 };
	my $err = $ok ? "" : $@;
	open(my $e, ">", $errf); print $e $err; close($e);
	# The redirect happened in here, so say so -- the parent's copy never changed.
	if (defined($REDIRECTED)) {
		open(my $r, ">", "$errf.redir"); print $r $REDIRECTED; close($r);
		}
	POSIX::_exit(0);
	}
waitpid($pid, 0);
my $err = -r $errf ? &read_file_contents($errf) : "";
$REDIRECTED = -r "$errf.redir" ? &read_file_contents("$errf.redir") : undef;
unlink($errf, "$errf.redir");
$err =~ s/\n$//;
return $err eq '' ? undef : $err;
}

# post_for(&tunnel, new?) -- render the editor for this tunnel and return the %in a browser
# would submit when the user clicks Save without touching anything.
sub post_for
{
my ($t, $new) = @_;
%FIELD = ();
%in = ();
my $junk = "";
open(my $old, ">&", \*STDOUT); close(STDOUT); open(STDOUT, ">", \$junk);
eval { &show_tunnel_form($t, $new, 'swanctl', 0) };
my $err = $@;
close(STDOUT); open(STDOUT, ">&", $old); close($old);
die $err if $err;
return &browser_post();
}

# ---------------------------------------------------------------------------
print "== create a tunnel through save_tunnel.cgi ==\n";
# ---------------------------------------------------------------------------
{
    %in = ('new' => 1, 'old' => '', 'name' => 'sitea',
           'kind' => 'site', 'version' => 2,
           'local_addrs' => '1.1.1.1', 'remote_addrs' => '2.2.2.2',
           'local_auth' => 'psk', 'remote_auth' => 'psk',
           'local_id_def' => 1, 'remote_id_def' => 1, 'local_sourceip_def' => 1,
           'proposals' => '', 'ike_strict' => 1, 'pools' => '',
           'dpd_delay_def' => 1, 'rekey_time_def' => 1, 'life_time_def' => 1,
           'mobike' => '', 'encap' => '',
           'nkids' => 1,
           'ts_0_local' => '10.0.0.0/24', 'ts_0_remote' => '10.9.0.0/24',
           'ts_0_mode' => 'tunnel', 'ts_0_strict' => 1, 'ts_0_start' => 'start',
           'ts_0_esp' => '', 'ts_0_dpd' => '',
           'ts_0_rekey_def' => 1, 'ts_0_life_def' => 1, 'ts_0_name_def' => 1);
    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "creating a tunnel succeeds".(defined($err) ? " -- $err" : ""));

    my $t = &tunnel('sitea');
    &ok($t, "the tunnel is on disk");
    &is($t->{'children'}->[0]->{'local_ts'}->[0], '10.0.0.0/24', "its selectors were written");
    &is($t->{'children'}->[0]->{'name'}, 'sitea', "its child took the tunnel's name");
}

# ---------------------------------------------------------------------------
print "\n== what gets WRITTEN must be valid swanctl syntax ==\n";
# roundtrip.pl has 169 assertions and none of them notice this: %defaultroute round-trips
# perfectly and is still wrong. swanctl.conf(5) does not accept it -- charon takes it for a
# DNS name, logs "resolving '%defaultroute' failed", then cannot determine a source address
# and assumes it is behind NAT. Every tunnel this module created carried it.
{
    # The default a NEW tunnel form starts from, per backend. This is where it came from:
    # the default was %defaultroute for both, so every swanctl tunnel started out invalid.
    &is(&new_tunnel_defaults('swanctl')->{'local'}->{'addrs'}, '%any',
        "a new swanctl tunnel defaults to %any");
    &is(&new_tunnel_defaults('stroke')->{'local'}->{'addrs'}, '%defaultroute',
        "...and a stroke one still to %defaultroute, which ipsec.conf does accept");

    my $file = &read_file_contents($config{'swanctl_addfile'});
    &ok($file !~ /%defaultroute/,
        "no %defaultroute reaches a swanctl config -- it is ipsec.conf syntax");
    &ok($file =~ /local_addrs/, "...and local_addrs was actually written");

    # A tunnel still carrying the bad value must be repaired by saving it, not preserved.
    my $t = &tunnel('sitea');
    $t->{'local'}->{'addrs'} = '%defaultroute';
    &save_swanctl_tunnel($t);
    &uncache();
    my $after = &read_file_contents($config{'swanctl_addfile'});
    &ok($after !~ /%defaultroute/, "an existing tunnel carrying it is repaired on save");
    &ok($after =~ /local_addrs = %any/, "...rewritten as %any, which means the same thing");

    # put the real address back for the tests that follow
    my $fix = &tunnel('sitea');
    $fix->{'local'}->{'addrs'} = '1.1.1.1';
    &save_swanctl_tunnel($fix);
    &uncache();
    &is(&tunnel('sitea')->{'local'}->{'addrs'}, '1.1.1.1', "restored");
}

print "\n== the tunnel type follows the radio, not a stray address pool ==\n";
# kind is never stored -- it is recomputed on read from remote_addrs and pools
# (swanctl-backend.pl:276). A pool left in a site-to-site config silently reclassified the
# tunnel as road-warrior, contradicting the radio the user had just set.
{
    my $t = &tunnel('sitea');
    %in = &post_for($t, 0);
    &is($in{'kind'}, 'site', "the tunnel is site-to-site");
    $in{'pools'} = 'clientpool';        # as if left over from experimenting
    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "save succeeds".(defined($err) ? " -- $err" : ""));

    my $after = &tunnel('sitea');
    &is($after->{'kind'}, 'site', "it is STILL site-to-site, not flipped to road-warrior");
    &is(scalar(@{$after->{'pools'} || []}), 0, "the pool was dropped, not written");

    # ...but a road-warrior tunnel must still be able to have one.
    %in = &post_for($t, 0);
    $in{'kind'} = 'roadwarrior';
    $in{'remote_addrs'} = '';           # what a road-warrior connection actually looks like
    $in{'pools'} = 'clientpool';
    $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "road-warrior save succeeds".(defined($err) ? " -- $err" : ""));
    my $rw = &tunnel('sitea');
    &is($rw->{'kind'}, 'roadwarrior', "and it reads back as road-warrior");
    &is($rw->{'pools'}->[0], 'clientpool', "with its pool kept");

    # put it back for the tests that follow
    %in = &post_for($rw, 0);
    $in{'kind'} = 'site'; $in{'remote_addrs'} = '2.2.2.2'; $in{'pools'} = '';
    &run_cgi("save_tunnel.cgi");
    &is(&tunnel('sitea')->{'kind'}, 'site', "restored to site-to-site");
}

print "\n== save an EXISTING tunnel, submitting exactly what a browser would ==\n";
# ---------------------------------------------------------------------------
# THE REGRESSION TEST. The Name box is disabled, so no name is submitted; save_tunnel.cgi
# has to take it from the hidden 'old' field. Before the fix this died with save_ename.
{
    my $t = &tunnel('sitea');
    &ok($t, "the tunnel to edit exists");
    %in = &post_for($t, 0);

    &ok(!exists($in{'name'}), "the browser submits no name (the box is disabled)");
    &is($in{'old'}, 'sitea', "only the hidden 'old' field carries it");

    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "saving an existing tunnel succeeds".(defined($err) ? " -- $err" : ""));
    &ok(defined($REDIRECTED), "...and it redirected rather than erroring");

    my $after = &tunnel('sitea');
    &ok($after, "the tunnel still exists under its own name");
    &is(scalar(@{$after->{'children'}}), 1, "its child survived");
    &is($after->{'children'}->[0]->{'name'}, 'sitea',
        "the child kept its name -- not '' or '-2' from an empty tunnel name");
    &is($after->{'children'}->[0]->{'local_ts'}->[0], '10.0.0.0/24', "selectors intact");
    &is($after->{'local'}->{'addrs'}, '1.1.1.1', "endpoints intact");
    &is(scalar(@{$after->{'local'}->{'auths'}}), 1, "auth rounds intact");
}

# ---------------------------------------------------------------------------
print "\n== a round-trip must not mutate what it did not touch ==\n";
# ---------------------------------------------------------------------------
{
    my $before = &read_file_contents($config{'swanctl_addfile'});
    my $t = &tunnel('sitea');
    %in = &post_for($t, 0);
    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "second save succeeds".(defined($err) ? " -- $err" : ""));
    my $after = &read_file_contents($config{'swanctl_addfile'});
    &is($after, $before, "saving an unchanged form leaves the file byte-identical");
}

# ---------------------------------------------------------------------------
print "\n== editing a field actually changes it ==\n";
# ---------------------------------------------------------------------------
{
    my $t = &tunnel('sitea');
    %in = &post_for($t, 0);
    $in{'ts_0_remote'} = '10.99.0.0/24';
    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "save succeeds".(defined($err) ? " -- $err" : ""));
    my $after = &tunnel('sitea');
    &is($after->{'children'}->[0]->{'remote_ts'}->[0], '10.99.0.0/24', "the edit landed");
    &is($after->{'name'}, 'sitea', "and the name is still right");
}

# ---------------------------------------------------------------------------
print "\n== adding a second pair through the form ==\n";
# ---------------------------------------------------------------------------
{
    my $t = &tunnel('sitea');
    %in = &post_for($t, 0);
    # What the form looks like after one click of "add another traffic selector pair":
    # one more block, filled in by the user.
    $in{'nkids'} = 2;
    $in{'ts_1_local'} = '172.16.0.0/24';
    $in{'ts_1_remote'} = '172.17.0.0/24';
    $in{'ts_1_mode'} = 'tunnel';
    $in{'ts_1_strict'} = 1;
    $in{'ts_1_start'} = 'start';
    $in{'ts_1_esp'} = '';
    $in{'ts_1_dpd'} = '';
    $in{'ts_1_rekey_def'} = 1;
    $in{'ts_1_life_def'} = 1;
    $in{'ts_1_name_def'} = 1;
    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "save succeeds".(defined($err) ? " -- $err" : ""));

    my $after = &tunnel('sitea');
    &is(scalar(@{$after->{'children'}}), 2, "the tunnel now has two pairs");
    &is($after->{'children'}->[0]->{'name'}, 'sitea', "first child keeps the plain name");
    &is($after->{'children'}->[1]->{'name'}, 'sitea-2',
        "second child is auto-named from the tunnel, not from an empty string");
    &is($after->{'children'}->[1]->{'local_ts'}->[0], '172.16.0.0/24', "its selectors landed");
    &is($after->{'children'}->[0]->{'local_ts'}->[0], '10.0.0.0/24', "the first is untouched");
}

# ---------------------------------------------------------------------------
print "\n== removing a pair with the Remove button ==\n";
# The button is a submit; save_tunnel.cgi turns it into a redraw with that block gone and
# the rest renumbered. Then the user saves, and the pair must actually leave the config --
# which the old checkbox never managed: it skipped the child on the way through and the
# writer, seeing no settings for it, left the whole section in the file.
{
    my $t = &tunnel('sitea');
    &is(scalar(@{$t->{'children'}}), 2, "starting from two pairs");
    %in = &post_for($t, 0);
    &is($in{'nkids'}, 2, "the form carries two blocks");
    &ok(defined($in{'ts_1_local'}), "block 1 is the second pair");

    # Click Remove on block 0 -- the FIRST one, so renumbering is actually exercised.
    my %kept = %in;
    &drop_ts_block(\%in, 0, 2);
    &is($in{'nkids'}, 1, "the form is down to one block");
    &is($in{'ts_0_local'}, $kept{'ts_1_local'},
        "the surviving pair moved down into slot 0");
    &ok(!exists($in{'ts_1_local'}), "and nothing is left in slot 1");

    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "saving after a removal succeeds".(defined($err) ? " -- $err" : ""));

    my $after = &tunnel('sitea');
    &is(scalar(@{$after->{'children'}}), 1, "the tunnel is down to one pair");
    &is($after->{'children'}->[0]->{'local_ts'}->[0], '172.16.0.0/24',
        "the pair that survived is the one that was NOT removed");
    my $file = &read_file_contents($config{'swanctl_addfile'});
    &ok($file !~ /10\.0\.0\.0\/24/,
        "the removed pair is gone from the FILE, not just from the model");
}

print "\n== the last pair cannot be removed ==\n";
{
    my $t = &tunnel('sitea');
    &is(scalar(@{$t->{'children'}}), 1, "one pair left");
    %in = &post_for($t, 0);
    # save_tunnel.cgi guards on $nk > 1, so a forged delkid on the last block is ignored
    # rather than producing a tunnel with no traffic selectors.
    $in{'delkid_0'} = 'Remove';
    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "a forged removal of the last pair does not error");
    &is(scalar(@{&tunnel('sitea')->{'children'}}), 1, "...and the pair is still there");
}

print "\n== blank blocks are still discarded ==\n";
# ---------------------------------------------------------------------------
{
    my $t = &tunnel('sitea');
    %in = &post_for($t, 0);
    # Five clicks of the button, nothing typed into any of them.
    $in{'nkids'} = 7;
    my $err = &run_cgi("save_tunnel.cgi");
    &ok(!defined($err), "save succeeds".(defined($err) ? " -- $err" : ""));
    my $after = &tunnel('sitea');
    # One pair by this point: the removal tests above took the other one out.
    &is(scalar(@{$after->{'children'}}), 1, "the empty blocks added nothing");
}

# ---------------------------------------------------------------------------
print "\n== the errors that SHOULD fire still do ==\n";
# ---------------------------------------------------------------------------
{
    my $t = &tunnel('sitea');

    %in = &post_for($t, 0);
    $in{'ts_0_local'} = ''; $in{'ts_0_remote'} = '';
    $in{'ts_1_local'} = ''; $in{'ts_1_remote'} = '';
    &is(&run_cgi("save_tunnel.cgi"), $text{'save_enots'},
        "a tunnel with no selectors at all is refused");

    %in = &post_for($t, 0);
    $in{'ts_0_local'} = 'not-a-subnet';
    &ok(defined(&run_cgi("save_tunnel.cgi")), "a bad subnet is refused");

    # The name guard must still bite on the path that DOES carry a name.
    %in = &post_for($t, 0);
    $in{'new'} = 1; $in{'name'} = 'bad name; rm -rf /';
    &is(&run_cgi("save_tunnel.cgi"), $text{'save_ename'},
        "a new tunnel with a shell-metacharacter name is refused");

    # And a forged POST cannot smuggle one in via 'old' either. It is refused before the
    # name check even runs, because no such tunnel exists to load -- which is why the error
    # is edit_egone rather than save_ename. Either way nothing reaches the shell.
    %in = &post_for($t, 0);
    $in{'old'} = 'bad name; rm -rf /';
    &is(&run_cgi("save_tunnel.cgi"), $text{'edit_egone'},
        "...and a forged 'old' is refused before it can name anything");
}

# ---------------------------------------------------------------------------
print "\n== an existing pre-shared key is locked against accidental replacement ==\n";
# The editor renders the key field readonly with a "change this key" box, unlocked by a few
# lines of JavaScript. That lock is browser-side and therefore not a control at all -- the
# one that counts is in save_tunnel.cgi, and this is what proves it holds.
{
    my $t = &tunnel('sitea');
    %in = &post_for($t, 0);
    $in{'psk'} = 'first-key-ever';
    &run_cgi("save_tunnel.cgi");
    &uncache();
    my ($sec) = grep { $_->{'type'} eq 'psk' } &list_secrets_all();
    &ok($sec, "a key can be set when none exists yet -- nothing to protect");
    &is($sec->{'secret'}, 'first-key-ever', "...and it is the key that was typed");

    # Now one exists. Typing over it without ticking the box must change nothing.
    %in = &post_for(&tunnel('sitea'), 0);
    $in{'psk'} = 'sneaky-overwrite';
    &run_cgi("save_tunnel.cgi");
    &uncache();
    ($sec) = grep { $_->{'type'} eq 'psk' } &list_secrets_all();
    &is($sec->{'secret'}, 'first-key-ever',
        "a POST carrying a new key WITHOUT psk_edit leaves the old key alone");

    # Generating must be gated the same way -- it replaces the key just as thoroughly.
    %in = &post_for(&tunnel('sitea'), 0);
    $in{'psk_gen'} = 1;
    &run_cgi("save_tunnel.cgi");
    &uncache();
    ($sec) = grep { $_->{'type'} eq 'psk' } &list_secrets_all();
    &is($sec->{'secret'}, 'first-key-ever', "...and neither does a forged psk_gen");

    # With the box ticked it goes through.
    %in = &post_for(&tunnel('sitea'), 0);
    $in{'psk'} = 'deliberate-change';
    $in{'psk_edit'} = 1;
    &run_cgi("save_tunnel.cgi");
    &uncache();
    ($sec) = grep { $_->{'type'} eq 'psk' } &list_secrets_all();
    &is($sec->{'secret'}, 'deliberate-change', "ticking psk_edit does replace the key");
}

print "\n== the version shown in the title comes from module.info ==\n";
{
    # Read from the file rather than hardcoded, so the number on the page is by
    # construction the number make-dist.sh puts in the package filename.
    my %info; &read_file("./module.info", \%info);
    &is(&module_version(), $info{'version'}, "module_version() matches module.info");
    &ok(&module_version() =~ /^\d+\.\d+/, "...and looks like a version");
}

print "\n== pools have the identical bug, so cover them the same way ==\n";
# ---------------------------------------------------------------------------
{
    %in = ('new' => 1, 'old' => '', 'name' => 'clients',
           'addrs' => '10.10.10.0/24');
    my $err = &run_cgi("save_pool.cgi");
    &ok(!defined($err), "creating a pool succeeds".(defined($err) ? " -- $err" : ""));
    my $p = &pool('clients');
    &ok($p, "the pool is on disk");

    # Editing: edit_pool.cgi renders the name box disabled for every writer, so a browser
    # submits no name. Before the fix this died with pool_ename.
    %in = ('new' => '', 'old' => 'clients', 'addrs' => '10.10.20.0/24');
    $err = &run_cgi("save_pool.cgi");
    &ok(!defined($err), "saving an existing pool succeeds".(defined($err) ? " -- $err" : ""));
    my $after = &pool('clients');
    &ok($after, "the pool still exists under its own name");
    &is($after->{'addrs'}, '10.10.20.0/24', "and the edit landed");

    %in = ('new' => '', 'old' => 'bad name!');
    &ok(defined(&run_cgi("save_pool.cgi")), "a forged 'old' is still refused");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail ? 1 : 0);
