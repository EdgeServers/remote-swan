# service-lib.pl
# Systemd unit discovery and service control for StrongSwan.
#
# ALL of the Ubuntu unit-naming mess is contained in this file and nowhere else.
#
# Why this is not as simple as checking for "strongswan.service":
#
#   Ubuntu 22.04 (verified by dpkg -c on the actual .debs):
#     charon-systemd      ships /lib/systemd/system/strongswan.service
#                           ExecStart=/usr/sbin/charon-systemd
#                           Alias=strongswan-swanctl.service     <-- a 4th name!
#     strongswan-starter  ships /lib/systemd/system/strongswan-starter.service
#                           ExecStart=/usr/sbin/ipsec start --nofork
#                         AND    /lib/systemd/system/ipsec.service -> strongswan-starter.service
#     strongswan-swanctl  ships /usr/sbin/swanctl + /etc/swanctl/** and NO unit at all
#
#   Ubuntu 18.04: the *starter* unit was itself named strongswan.service.
#
# So the string "strongswan.service" names charon-systemd on 22.04 and the starter on 18.04.
# Matching units by NAME is therefore wrong on at least one supported release. We match on
# ExecStart instead, which is unambiguous on every release.
#
# NEITHER unit declares Conflicts= (verified). Both run charon; both bind the same netlink
# XFRM sockets. Two active daemons is a broken machine, so we detect and report it rather
# than silently picking a winner.

# Every name either stack can appear under. strongswan-swanctl.service comes from the
# Alias= line in strongswan.service and would be missed by an obvious candidate list.
@unit_candidates = ( "strongswan.service",
		     "strongswan-swanctl.service",
		     "charon-systemd.service",
		     "strongswan-starter.service",
		     "ipsec.service" );

# ExecStart signatures. These are matched against the real ExecStart= of each unit.
$swanctl_exec_re = qr/charon-systemd/;
$stroke_exec_re = qr{/ipsec\s+start};

# find_units()
# Returns a list of hash refs describing every StrongSwan-ish systemd unit on the system,
# de-duplicated by identity. Each is:
#   { 'id' => 'strongswan-starter.service', 'names' => [ ... ], 'exec' => '...',
#     'state' => 'enabled'|'disabled'|..., 'active' => 'active'|'inactive'|...,
#     'kind' => 'swanctl'|'stroke'|undef }
#
# Dedup is by the Names= property, not by the name we asked for: asking systemd about
# ipsec.service and strongswan-starter.service returns the SAME unit, and counting it twice
# would make a healthy box look like the both-active error state.
sub find_units
{
return @find_units_cache if ($find_units_cached);
&has_command("systemctl") || return ( );
my (@rv, %seen);
foreach my $c (@unit_candidates) {
	my $out = &backquote_command(
	    "systemctl show ".quotemeta($c).
	    " -p Id -p Names -p ExecStart -p UnitFileState -p ActiveState 2>/dev/null");
	next if ($?);
	my %p;
	foreach my $l (split(/\r?\n/, $out)) {
		$l =~ /^([^=]+)=(.*)$/ || next;
		$p{$1} = $2;
		}
	# A unit that does not exist still yields output, but with no Id / an empty
	# LoadState. Skip anything without a real ExecStart.
	next if (!$p{'Id'} || !$p{'ExecStart'});
	next if ($seen{$p{'Id'}}++);

	# ExecStart shows as: { path=/usr/sbin/ipsec ; argv[]=/usr/sbin/ipsec start --nofork ; ... }
	my $exec = $p{'ExecStart'};
	my $kind = $exec =~ $swanctl_exec_re ? 'swanctl' :
		   $exec =~ $stroke_exec_re  ? 'stroke'  : undef;
	next if (!$kind);

	push(@rv, { 'id' => $p{'Id'},
		    'names' => [ split(/\s+/, $p{'Names'}) ],
		    'exec' => $exec,
		    'state' => $p{'UnitFileState'},
		    'active' => $p{'ActiveState'},
		    'kind' => $kind });
	}
@find_units_cache = @rv;
$find_units_cached = 1;
return @rv;
}

# find_unit_by_kind(kind)
# Returns the unit hash for 'swanctl' or 'stroke', or undef.
sub find_unit_by_kind
{
my ($kind) = @_;
my ($u) = grep { $_->{'kind'} eq $kind } &find_units();
return $u;
}

# backend_states()
# Returns a hash of the full install/run state of both backends. This is the single
# source of truth for detection and for the index.cgi banner.
sub backend_states
{
return %backend_states_cache if (%backend_states_cache);
my %s;

my $su = &find_unit_by_kind('swanctl');
$s{'swanctl'} = {
	'installed' => (&has_command($config{'swanctl_cmd'}) &&
			-d $config{'swanctl_dir'}) ? 1 : 0,
	'unit' => $su,
	'active' => $su && $su->{'active'} eq 'active' ? 1 : 0,
	'enabled' => $su && $su->{'state'} eq 'enabled' ? 1 : 0,
	'has_conns' => &swanctl_has_conns(),
	'conf' => $config{'swanctl_conf'},
	};

my $tu = &find_unit_by_kind('stroke');
$s{'stroke'} = {
	'installed' => (&has_command($config{'ipsec_cmd'}) &&
			-r $config{'ipsec_conf'}) ? 1 : 0,
	'unit' => $tu,
	'active' => $tu && $tu->{'active'} eq 'active' ? 1 : 0,
	'enabled' => $tu && $tu->{'state'} eq 'enabled' ? 1 : 0,
	'has_conns' => &stroke_has_conns(),
	'conf' => $config{'ipsec_conf'},
	};

%backend_states_cache = %s;
return %s;
}

# swanctl_has_conns()
# Cheap textual check for a real connections block. Deliberately does NOT parse -- this
# runs on every page load and must stay fast. Phase 4 replaces the parse-based answer.
sub swanctl_has_conns
{
return 0 if (!-r $config{'swanctl_conf'});
my @files = ( $config{'swanctl_conf'} );
push(@files, glob("$config{'swanctl_dir'}/conf.d/*.conf"));
foreach my $f (@files) {
	my $lref = &read_file_lines($f, 1);
	my $inconn = 0;
	foreach my $l (@$lref) {
		my $t = $l;
		$t =~ s/#.*$//;
		$inconn = 1 if ($t =~ /^\s*connections\s*\{/);
		# any non-blank, non-brace line inside connections {} counts
		return 1 if ($inconn && $t =~ /\S/ && $t !~ /^\s*[{}]?\s*$/ &&
			     $t !~ /^\s*connections\s*\{/);
		}
	}
return 0;
}

# stroke_has_conns()
# True if ipsec.conf defines at least one real 'conn' other than %default.
# On a fresh Ubuntu install ipsec.conf contains only "config setup", so presence of the
# file proves nothing -- which is exactly why detection cannot key off file existence.
sub stroke_has_conns
{
return 0 if (!-r $config{'ipsec_conf'});
my $lref = &read_file_lines($config{'ipsec_conf'}, 1);
foreach my $l (@$lref) {
	my $t = $l;
	$t =~ s/#.*$//;
	return 1 if ($t =~ /^\s*conn\s+(\S+)/ && $1 ne '%default');
	}
return 0;
}

# backend_conflict([&states])
# Returns one of:
#   'none'      - nothing to report; normal operation
#   'both_idle' - both installed and both enabled at boot, but neither running yet
#   'warn'      - one running, and the OTHER is enabled at boot so it will conflict
#   'error'     - both ACTIVE. Machine is broken; all writes must be refused.
#
# Having both stacks installed is not itself a problem, and saying so would be crying
# wolf: apt leaves strongswan-starter in place when strongswan-swanctl is added, so
# "both installed" is the normal state on any upgraded box. What actually breaks a
# machine is two charons running at once -- they bind the same netlink XFRM sockets and
# write the same kernel SAD/SPD, and neither unit declares Conflicts=.
#
# So the idle stack is only worth warning about when it is ENABLED at boot: that is the
# case where a reboot silently turns a working box into a broken one. A stack that is
# installed but disabled is dormant and harmless.
#
# Takes an optional states hashref so every reachable combination can be tested without
# having to actually install and start daemons.
sub backend_conflict
{
my ($st) = @_;
my %s = $st ? %$st : &backend_states();
return 'none' if (!$s{'swanctl'}->{'installed'} || !$s{'stroke'}->{'installed'});

my $active = $s{'swanctl'}->{'active'} + $s{'stroke'}->{'active'};
return 'error' if ($active == 2);

if ($active == 1) {
	my $other = $s{'swanctl'}->{'active'} ? 'stroke' : 'swanctl';
	return $s{$other}->{'enabled'} ? 'warn' : 'none';
	}

# Neither running. Only a problem if both would come up at boot.
return ($s{'swanctl'}->{'enabled'} && $s{'stroke'}->{'enabled'}) ? 'both_idle' : 'none';
}

# charon_logfile()
# The file charon writes to, for the log panel on the live page.
#
# charon can log to a dedicated file (configured under charon.filelog in
# strongswan.d/charon-logging.conf) or, by default, to syslog -- which on Debian/Ubuntu
# lands in /var/log/syslog. We reuse the syslog module's own view of where things go
# (syslog::get_config), the same discovery before_start() already uses, and fall back to
# the module's configured logfile.
sub charon_logfile
{
# A dedicated charon filelog wins if one is configured and readable.
foreach my $f ('/var/log/charon.log', '/var/log/strongswan/charon.log') {
	return $f if (-r $f);
	}
if (&foreign_check("syslog")) {
	&foreign_require("syslog", "syslog-lib.pl");
	my $conf = eval { &syslog::get_config() };
	if ($conf) {
		# Prefer a destination that captures auth/daemon facilities, where charon
		# and the ipsec starter log. Otherwise the catch-all file.
		my ($auth) = grep { $_->{'file'} && -r $_->{'file'} &&
				    $_->{'sel'} =~ /auth|daemon|\*\.\*/ } @$conf;
		return $auth->{'file'} if ($auth);
		my ($any) = grep { $_->{'file'} && -r $_->{'file'} } @$conf;
		return $any->{'file'} if ($any);
		}
	}
return $config{'logfile'} && -r $config{'logfile'} ? $config{'logfile'} : undef;
}

# check_writable()
# Call at the top of every save_*.cgi. Refuses to write when two charons are fighting.
sub check_writable
{
&backend_conflict() eq 'error' && &error($text{'conflict_ewrite'});
}

# ---------------------------------------------------------------------------
# Service control
#
# Everything goes through the `init` module rather than hand-rolled systemctl calls:
# init::action_status already encodes the UnitFileState/is-enabled fallback dance
# (init-lib.pl:589-604) and returns Webmin's 0/1/2 convention, which bootup.cgi expects.
# ---------------------------------------------------------------------------

# unit_action_name([backend])
# The name to hand to init::*_action for a backend's unit, e.g. 'strongswan-starter'.
# Derived from the unit we actually discovered by ExecStart, never guessed.
sub unit_action_name
{
my ($b) = @_;
$b ||= &detect_backend();
my $u = &find_unit_by_kind($b) || return undef;
my $n = $u->{'id'};
$n =~ s/\.service$//;
return $n;
}

# start_backend([backend]) / stop_backend / restart_backend
# Each returns (ok, output).
sub start_backend
{
my ($b) = @_;
my $n = &unit_action_name($b) || return (0, $text{'ctl_enounit'});
&foreign_require("init", "init-lib.pl");
&before_start();
my ($ok, $out) = &init::start_action($n);
return ($ok, $out) if (!$ok);
my $err = &after_start();
return $err ? (0, $out."\n".$err) : (1, $out);
}

sub stop_backend
{
my ($b) = @_;
my $n = &unit_action_name($b) || return (0, $text{'ctl_enounit'});
&foreign_require("init", "init-lib.pl");
return &init::stop_action($n);
}

sub restart_backend
{
my ($b) = @_;
my $n = &unit_action_name($b) || return (0, $text{'ctl_enounit'});
&foreign_require("init", "init-lib.pl");
&before_start();
my ($ok, $out) = &init::restart_action($n);
return ($ok, $out) if (!$ok);
my $err = &after_start();
return $err ? (0, $out."\n".$err) : (1, $out);
}

# boot_status([backend])
# Webmin's 0/1/2: 0 = no such action, 1 = exists but not enabled, 2 = enabled at boot.
sub boot_status
{
my ($b) = @_;
my $n = &unit_action_name($b) || return 0;
&foreign_require("init", "init-lib.pl");
return &init::action_status($n);
}

sub enable_backend_at_boot
{
my ($b) = @_;
my $n = &unit_action_name($b) || return 0;
&foreign_require("init", "init-lib.pl");
return &init::enable_at_boot($n);
}

sub disable_backend_at_boot
{
my ($b) = @_;
my $n = &unit_action_name($b) || return 0;
&foreign_require("init", "init-lib.pl");
return &init::disable_at_boot($n);
}

# ---------------------------------------------------------------------------
# Start-time error detection
#
# charon validates its configuration when it LOADS, not when the process starts. So
# `systemctl start` returning success tells you almost nothing: the daemon is up, and
# every one of your connections may have been rejected. The stock module noticed this and
# scanned the log after starting (ipsec-lib.pl:238-280); that idea is worth keeping.
#
# Two changes from the original: the grep is scoped to charon/ipsec/swanctl tags instead of
# any line matching /error/i anywhere in syslog, and the fixed sleep(5) is replaced by
# polling is_running() -- a fixed sleep is both too slow when it works and too short when
# the machine is loaded.
# ---------------------------------------------------------------------------

# before_start()
# Remember where each log file ends, so after_start only looks at what is new.
sub before_start
{
@ipsec_logfiles = ( $config{'logfile'} );
if (&foreign_check("syslog")) {
	&foreign_require("syslog", "syslog-lib.pl");
	my $conf = &syslog::get_config();
	foreach my $c (@$conf) {
		push(@ipsec_logfiles, $c->{'file'})
			if ($c->{'file'} && -f $c->{'file'});
		}
	}
@ipsec_logfiles = grep { $_ && -r $_ } &unique(@ipsec_logfiles);
@ipsec_logfile_sizes = map { my @st = stat($_); $st[7] } @ipsec_logfiles;
}

# after_start()
# Returns an HTML error string describing any new charon errors, or undef.
sub after_start
{
# Wait for the daemon to come up rather than sleeping a fixed 5 seconds.
for (my $i = 0; $i < 20; $i++) {
	last if (&is_running());
	select(undef, undef, undef, 0.5);
	}
my @errs;
for (my $i = 0; $i < @ipsec_logfiles; $i++) {
	open(my $fh, "<", $ipsec_logfiles[$i]) || next;
	seek($fh, $ipsec_logfile_sizes[$i], 0);
	while(my $l = <$fh>) {
		$l =~ s/\r|\n//g;
		# Only charon's own output, and only real failures. The stock module
		# matched /ipsec/i && /error/i across all of syslog, which picks up
		# unrelated noise on a busy box.
		next if ($l !~ /\b(charon|ipsec|swanctl|starter)\b/i);
		next if ($l !~ /\b(error|failed|unable|invalid|rejected|no config)\b/i);
		# A plugin charon cannot load is not a configuration error. It tries a fixed
		# list and logs every one its build does not include -- a stock Debian or
		# Ubuntu box fails a dozen (tpm, rdrand, gcrypt, af-alg, curve25519, chapoly,
		# ...) on every start, none of which says anything about the tunnels. Reporting
		# them here cried wolf after every single start, which is worse than saying
		# nothing: it teaches people to dismiss the one message that matters when a
		# real config error does occur.
		next if ($l =~ /plugin\s+'[^']*':\s*failed to load/i);
		$l =~ s/^(\S+)\s+(\d+)\s+(\d+:\d+:\d+)\s+(\S+)\s+//;
		push(@errs, $l);
		}
	close($fh);
	}
return undef if (!@errs);
return &text('ctl_elog', "<pre>".&html_escape(join("\n", @errs))."</pre>");
}

1;
