# remotswan-lib.pl
# Common functions for managing StrongSwan IPsec (swanctl/vici and ipsec.conf/stroke).
#
# Design note -- the canonical connection model is a VIEW FOR THE UI, never the source of
# truth. Each backend keeps its own native parse tree with line/eline/file offsets and
# writes by splicing those lines in place. We never regenerate a config file from the
# model. That is what preserves comments, includes, ordering and every directive we do
# not model. (The stock 'ipsec' module regenerates and alphabetically re-sorts each conn
# body -- see ipsec-lib.pl:112 conn_lines() -- which silently strips comments on save.)

# Finding WebminCore.
#
# Every Webmin module opens with `BEGIN { push(@INC, ".."); }`, which works because a
# module lives at <root>/<module> and miniserv chdir()s there before exec()ing the CGI.
# miniserv passes no -I, and PERLLIB gets only <root>/vendor_perl -- so this one relative
# entry is the ONLY way WebminCore.pm is found.
#
# That breaks when the module directory is a symlink pointing OUT of the Webmin tree,
# which is the normal shape of a development install (and of a git checkout symlinked into
# place). ".." is resolved by the kernel against the symlink's TARGET, so
# /usr/share/webmin/remotswan/.. lands in the checkout's parent, not <root>, and the
# module dies with "Can't locate WebminCore.pm" before it can report anything useful.
# Webmin's own clone symlinks never hit this because they point back inside the tree.
#
# So: keep the conventional entry, and add the root that miniserv exports in SERVER_ROOT
# (miniserv.pl:2614). Fall back to deriving it TEXTUALLY from $0 -- textual, because
# asking the OS to resolve "$dir/.." would follow the symlink right back to the wrong
# place.
BEGIN {
push(@INC, "..");
push(@INC, $ENV{'SERVER_ROOT'}) if ($ENV{'SERVER_ROOT'} && -r "$ENV{'SERVER_ROOT'}/WebminCore.pm");
if ($0 =~ m{^(.*)/[^/]+/[^/]+$} && -r "$1/WebminCore.pm") {
	push(@INC, $1);
	}
};
use WebminCore;
&init_config();

# init_config() populates %config, %gconfig, %text and $module_name, but NOT %access --
# despite the name, it has no ACL step. Each module reads its own ACL, conventionally at
# the top of its library (cf. net/net-lib.pl:7, syslog/syslog-lib.pl:7).
#
# Getting this wrong is not cosmetic: every $access{...} test then reads an empty hash, so
# index.cgi silently drops the tunnel list and save_tunnel.cgi's
# `$access{'tunnels'} == 2 || &error(...)` refuses every save. The module looks installed
# and reports its backend correctly, but cannot actually do anything.
#
# get_module_acl() falls back to this module's defaultacl file (web-lib-funcs.pl:4861)
# when a user has no explicit ACL, which is where our default permissions come from.
%access = &get_module_acl();

# Note the leading './'. Perl 5.26 removed '.' from @INC, so a bare
# do 'service-lib.pl' fails silently here (the stock ipsec module still uses that form).
do './service-lib.pl';

# Ceiling on traffic-selector pairs (swanctl children) per tunnel. Not a limit anyone will
# meet by hand -- it exists because the editor's block count and save_tunnel.cgi's parse
# loop are both driven by an 'nkids' form field, and that is attacker-controlled input
# driving a loop. Shared so the two cannot disagree about where the ceiling is.
$max_children = 64;

# module_version()
# This module's own version, from its module.info.
#
# Read from the file rather than hardcoded so it cannot drift from what was actually
# shipped -- make-dist.sh takes the package name and version from the same line, so the
# number on the page is by construction the number in the .wbm.gz. Returns '' if the file
# is unreadable, which is not worth an error: a missing version should cost a title
# suffix, not the page.
sub module_version
{
return $module_version_cache if (defined($module_version_cache));
my %info;
&read_file("$module_root_directory/$module_name/module.info", \%info) ||
	&read_file("./module.info", \%info);
return $module_version_cache = ($info{'version'} || '');
}

# parse_ago(text)
# The "12s" of "established 12s ago", or the "5 minutes" of "ESTABLISHED 5 minutes ago",
# as a number of seconds. undef if there is nothing to read.
#
# One parser for both backends on purpose: swanctl prints a bare unit-suffixed count while
# `ipsec status` spells the units out, and the two are not worth two code paths. Anything
# unrecognised yields undef rather than a wrong number -- an empty column is honest, a
# fabricated uptime is not.
sub parse_ago
{
my ($s) = @_;
return undef if (!defined($s) || $s eq '');
my $t = 0;
my $seen = 0;
while ($s =~ /(\d+)\s*(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|[smhd])\b/gi) {
	my ($n, $u) = ($1, lc($2));
	$seen++;
	$t += $u =~ /^(s|sec)/  ? $n
	    : $u =~ /^(m|min)/  ? $n * 60
	    : $u =~ /^(h|hr)/   ? $n * 3600
	    :                     $n * 86400;
	}
return $seen ? $t : undef;
}

# new_tunnel_defaults(backend)
# The canonical tunnel a fresh "add tunnel" form starts from. Shared because both scripts
# that render the editor need the same starting point -- see tunnel-form.pl.
sub new_tunnel_defaults
{
my ($backend) = @_;
return { 'name' => '',
	 'backend' => $backend,
	 'kind' => 'site',
	 'version' => 2,
	 # %defaultroute is ipsec.conf syntax and swanctl.conf(5) does not accept it: charon
	 # takes it for a DNS name, fails to resolve it, and then cannot work out a source
	 # address. %any is swanctl's own default and means the same thing here.
	 'local'  => { 'addrs' => $backend eq 'swanctl' ? '%any' : '%defaultroute',
		       'auths' => [ { 'auth' => 'psk', 'certs' => [], 'cacerts' => [] } ] },
	 'remote' => { 'addrs' => '',
		       'auths' => [ { 'auth' => 'psk', 'certs' => [], 'cacerts' => [] } ] },
	 'children' => [ { 'local_ts' => [ ], 'remote_ts' => [ ],
			   'mode' => 'tunnel', 'esp_proposals' => [ ],
			   'strict' => 1, 'start_action' => 'start' } ],
	 'proposals' => [ ], 'ike_strict' => 1,
	 'pools' => [ ], 'vips' => [ ],
	 'inherited' => { }, 'unknown' => { } };
}

# detect_backend()
# Returns 'swanctl', 'stroke' or undef.
#
# Never detect on config-file presence alone: /etc/ipsec.conf exists on a fresh Ubuntu box
# containing only "config setup", and installing the swanctl stack leaves it in place. What
# is actually RUNNING is the only reliable signal, so it is checked first.
sub detect_backend
{
return $config{'backend'} if ($config{'backend'} =~ /^(swanctl|stroke)$/);
return $detect_backend_cache if (defined($detect_backend_cache));
my %s = &backend_states();

# 1. A daemon is actually running -> that is the truth, whatever the files say
return $detect_backend_cache = 'swanctl' if ($s{'swanctl'}->{'active'});
return $detect_backend_cache = 'stroke'  if ($s{'stroke'}->{'active'});

# 2. Nothing running: prefer whichever has real (non-comment) config
return $detect_backend_cache = 'swanctl' if ($s{'swanctl'}->{'installed'} &&
					     $s{'swanctl'}->{'has_conns'});
return $detect_backend_cache = 'stroke'  if ($s{'stroke'}->{'installed'} &&
					     $s{'stroke'}->{'has_conns'});

# 3. Installed but unconfigured: prefer the modern stack
return $detect_backend_cache = 'swanctl' if ($s{'swanctl'}->{'installed'});
return $detect_backend_cache = 'stroke'  if ($s{'stroke'}->{'installed'});

return $detect_backend_cache = undef;
}

# ---------------------------------------------------------------------------
# Durations
#
# Backend-NEUTRAL, despite having started life in the stroke backend. Both stacks use the
# same format: swanctl.conf(5) TIME FORMATS says "the time is specified in seconds. The s,
# m, h and d suffixes explicitly define the units", and ipsec.conf(5) is the same.
#
# They live here because save_tunnel.cgi validates durations for BOTH backends. When they
# were stroke-only, saving any tunnel on the swanctl backend died with "Undefined
# subroutine &main::stroke_secs" -- stroke-backend.pl is not loaded in that case.
# ---------------------------------------------------------------------------

# parse_duration(str) -> seconds, or undef if malformed
sub parse_duration
{
my ($s) = @_;
return undef if (!defined($s) || $s !~ /^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$/i);
my ($n, $u) = ($1, lc($2));
return int($n * ($u eq 'm' ? 60 : $u eq 'h' ? 3600 : $u eq 'd' ? 86400 : 1));
}

# format_duration(seconds) -> compact string using the largest exact unit.
# Deliberately not used to normalise values read from a file: rewriting a user's "4h" as
# "14400" would produce a spurious diff on every save.
sub format_duration
{
my ($n) = @_;
return undef if (!defined($n));
return ($n % 86400 == 0 && $n) ? ($n/86400)."d" :
       ($n % 3600 == 0 && $n)  ? ($n/3600)."h"  :
       ($n % 60 == 0 && $n)    ? ($n/60)."m"    : $n."s";
}

# module_configured()
# True if this module's own settings were ever installed.
#
# %config comes from $config_directory/<module>/config, which Webmin populates at install
# time by running copyconfig.pl to pick the right config-<os> file. A module dropped into
# place by hand -- a symlink, a git checkout, a clone -- never gets that step, and
# init_config() has no fallback to the module's own config-<os>. %config is then simply
# EMPTY: every path is undef, so has_command(undef) fails, and detection concludes
# "StrongSwan is not installed" on a box where it plainly is.
#
# That misdiagnosis is worse than an error, so name the real cause.
sub module_configured
{
return $config{'ipsec_cmd'} || $config{'swanctl_cmd'} ? 1 : 0;
}

# backend_label(backend)
# Human-readable name for a backend.
sub backend_label
{
my ($b) = @_;
return $b eq 'swanctl' ? $text{'backend_swanctl'} :
       $b eq 'stroke' ? $text{'backend_stroke'} : $text{'backend_none'};
}

# get_strongswan_version()
# Returns (userland_version, kernel_version) or an empty list.
#
# Do NOT reuse the stock module's regex (ipsec-lib.pl:287):
#   /(FreeS\/WAN|Openswan|StrongSWAN|Libreswan)\s+([^ \n\(]+)/i
# Against the real 5.9.5 output "Linux strongSwan U5.9.5/K6.8.0-124-generic" it captures
# the version as "U5.9.5/K6.8.0-124-generic" -- userland and kernel glued together.
sub get_strongswan_version
{
return @get_strongswan_version_cache if (@get_strongswan_version_cache);
my $cmd = &has_command($config{'ipsec_cmd'}) ? $config{'ipsec_cmd'} :
	  &has_command($config{'swanctl_cmd'}) ? $config{'swanctl_cmd'} : undef;
$cmd || return ( );
my $out = &backquote_command("$cmd --version 2>&1");
if ($out =~ m{strongSwan\s+U([\d.]+(?:[a-z]+\d*)?)/K(\S+)}i) {
	@get_strongswan_version_cache = ( $1, $2 );
	}
elsif ($out =~ m{strongSwan\s+([\d.]+(?:[a-z]+\d*)?)}i) {
	# swanctl --version and some builds print no kernel part
	@get_strongswan_version_cache = ( $1, undef );
	}
return @get_strongswan_version_cache;
}

# ---------------------------------------------------------------------------
# Backend dispatch
#
# CGIs call only these. They never reach into a backend directly, which is what keeps the
# swanctl/stroke asymmetry out of the UI layer.
#
# Backend libs are loaded lazily with a plain `do` -- same module, same namespace, so
# foreign_require would be wrong here.
# ---------------------------------------------------------------------------

# load_backend([backend])
# Pulls in the backend lib on first use. Returns the backend name, or undef.
sub load_backend
{
my ($b) = @_;
$b ||= &detect_backend();
return undef if (!$b);
if (!$backend_loaded{$b}) {
	my $f = $b eq 'swanctl' ? 'swanctl-backend.pl' : 'stroke-backend.pl';
	do "./$f";
	&error(&text('err_backendload', $f, "$@")) if ($@);
	$backend_loaded{$b} = 1;
	}
return $b;
}

# list_tunnels()
# All configured tunnels, as canonical models.
sub list_tunnels
{
my $b = &load_backend() || return ( );
return $b eq 'swanctl' ? &list_swanctl_tunnels() : &list_stroke_tunnels();
}

# get_tunnel(name)
sub get_tunnel
{
my ($name) = @_;
my ($t) = grep { $_->{'name'} eq $name } &list_tunnels();
return $t;
}

# is_running()
sub is_running
{
my $b = &load_backend() || return 0;
return $b eq 'swanctl' ? &swanctl_is_running() : &stroke_is_running();
}

# list_sas()
# Live security associations.
sub list_sas
{
my $b = &load_backend() || return ( );
return $b eq 'swanctl' ? &swanctl_list_sas() : &stroke_list_sas();
}

# save_tunnel(&tunnel)
# Writes an existing tunnel back. Returns 1 if anything changed, 0 if it was a no-op.
sub save_tunnel
{
my ($t) = @_;
my $b = &load_backend($t->{'backend'}) || &error($text{'edit_ebackend'});
return $b eq 'swanctl' ? &save_swanctl_tunnel($t) : &save_stroke_tunnel($t);
}

# create_tunnel(&tunnel)
sub create_tunnel
{
my ($t) = @_;
my $b = &load_backend($t->{'backend'}) || &error($text{'edit_ebackend'});
return $b eq 'swanctl' ? &create_swanctl_tunnel($t) : &create_stroke_tunnel($t);
}

# delete_tunnel(&tunnel)
sub delete_tunnel
{
my ($t) = @_;
my $b = &load_backend($t->{'backend'}) || &error($text{'edit_ebackend'});
return $b eq 'swanctl' ? &delete_swanctl_tunnel($t) : &delete_stroke_tunnel($t);
}

# apply_config()
# Loads the current configuration into the running daemon. Returns an error string, or
# undef on success.
#
# This is deliberately NOT a restart. `swanctl --load-all` and `ipsec reload` both apply
# config without tearing down established SAs. The stock module labels its button "Apply
# Configuration" but calls /etc/init.d/ipsec restart (ipsec/index.cgi:118), dropping every
# tunnel on the box -- a genuinely surprising thing for an "apply" button to do.
sub apply_config
{
my $b = &load_backend() || return $text{'edit_ebackend'};
return 0 if (!&is_running());     # nothing loaded, nothing to reload
return $b eq 'swanctl' ? &swanctl_apply_config() : &stroke_apply_config();
}

# sas_traffic(&sas)
# Rolls the per-child byte/packet counters up to per-connection totals.
# Returns { conn => { bytes_in, bytes_out, packets_in, packets_out }, ... }, covering
# only connections that have at least one child SA carrying counters.
#
# swanctl reports counters on the CHILD SAs; a connection can have several, so they sum.
# Direction is from this host's point of view: 'in' is received (decrypted), 'out' is sent.
sub sas_traffic
{
my ($sas) = @_;
my %rv;
foreach my $s (@$sas) {
	next if (!$s->{'child'});
	my $c = $s->{'conn'};
	$rv{$c} ||= { 'bytes_in' => 0, 'bytes_out' => 0,
		      'packets_in' => 0, 'packets_out' => 0 };
	foreach my $k (qw(bytes_in bytes_out packets_in packets_out)) {
		$rv{$c}->{$k} += $s->{$k} || 0;
		}
	}
return \%rv;
}

# tunnel_status(name, &sas)
# 'up' | 'connecting' | 'down'
sub tunnel_status
{
my ($name, $sas) = @_;
my $b = &load_backend() || return 'down';
return $b eq 'swanctl' ? &swanctl_tunnel_status($name, $sas)
		       : &stroke_tunnel_status($name, $sas);
}

# Auth methods offered in the editor. 'psk' and 'pubkey' are the site-to-site staples;
# the eap-* and xauth entries are what make a road-warrior connection work.
@auth_methods = ( [ 'psk', 'auth_psk' ],
		  [ 'pubkey', 'auth_pubkey' ],
		  [ 'eap-mschapv2', 'auth_eapmschap' ],
		  [ 'eap-radius', 'auth_eapradius' ],
		  [ 'eap-tls', 'auth_eaptls' ],
		  [ 'xauth', 'auth_xauth' ] );

# auth_options()
# [ value, label ] pairs for a ui_select of auth methods.
sub auth_options
{
return ( [ '', $text{'auth_none'} ],
	 map { [ $_->[0], $text{$_->[1]} ] } @auth_methods );
}

# inherited_note(&tunnel, key)
# If a directive's effective value came from `also=` or `conn %default` rather than the
# tunnel itself, return a note saying so. The editor shows inherited values so the user
# sees what is actually in effect, but they must be visibly distinct: saving one back as
# the tunnel's own directive would silently detach it from its defaults.
sub inherited_note
{
my ($t, $key) = @_;
my $src = $t->{'inherited'}->{$key};
return "" if (!$src);
return " <font color=#888888><i>(".&text('edit_inherited',
					 &html_escape($src)).")</i></font>";
}

# validate_subnet(str)
# Returns an error string, or undef if the CIDR is valid.
#
# StrongSwan is dual-stack. The stock module's save.cgi validates with `$2 <= 32`, which
# silently rejects every IPv6 subnet -- do not inherit that.
sub validate_subnet
{
my ($s) = @_;
$s =~ s/^\s+|\s+$//g;
return undef if ($s eq '');
my ($addr, $mask) = $s =~ m{^([^/]+)(?:/(\d+))?$};
return &text('edit_esubnet', &html_escape($s)) if (!defined($addr));
if (&check_ip6address($addr)) {
	return &text('edit_emask6', &html_escape($s))
		if (defined($mask) && $mask > 128);
	return undef;
	}
if (&check_ipaddress($addr)) {
	return &text('edit_emask4', &html_escape($s))
		if (defined($mask) && $mask > 32);
	return undef;
	}
return &text('edit_esubnet', &html_escape($s));
}

# validate_endpoint(str)
# An endpoint may be an IP, a hostname, or one of strongSwan's magic tokens.
sub validate_endpoint
{
my ($s) = @_;
$s =~ s/^\s+|\s+$//g;
return undef if ($s eq '' || $s =~ /^%(any|defaultroute)$/i);
return undef if (&check_ipaddress($s) || &check_ip6address($s));
# Something built only of digits and dots was meant to be an IPv4 address, and did not
# pass check_ipaddress above. Treat it as the typo it is rather than accepting it as a
# hostname -- it is syntactically a legal name, but charon would only fail to resolve it
# much later, at config-load time.
return &text('edit_eendpoint', &html_escape($s)) if ($s =~ /^[\d.]+$/);
# Otherwise a hostname is legal; charon resolves it at load time.
return undef if ($s =~ /^[A-Za-z0-9]([A-Za-z0-9\-\.]*[A-Za-z0-9])?$/);
return &text('edit_eendpoint', &html_escape($s));
}

# split_list(str)
# Splits a comma/whitespace separated UI field into a clean list.
sub split_list
{
my ($s) = @_;
return ( ) if (!defined($s));
return grep { $_ ne '' } split(/[\s,]+/, $s);
}

# ---------------------------------------------------------------------------
# Secrets
#
# The two backends' secret stores are structurally unrelated: ipsec.secrets is a flat,
# indentation-continued "ids : TYPE value" file, while swanctl keeps nested blocks inside
# swanctl.conf. So only the LOGICAL object is unified -- type, ids, secret, file -- and
# each backend has its own serializer. There is no shared file format and no attempt to
# invent one.
# ---------------------------------------------------------------------------

sub list_secrets_all
{
my $b = &load_backend() || return ( );
return $b eq 'swanctl' ? &list_swanctl_secrets() : &list_stroke_secrets();
}

sub get_secret
{
my ($idx) = @_;
my ($s) = grep { $_->{'idx'} == $idx } &list_secrets_all();
return $s;
}

sub save_secret
{
my ($s) = @_;
my $b = &load_backend() || &error($text{'edit_ebackend'});
return $b eq 'swanctl' ? &save_swanctl_secret($s) : &save_stroke_secret($s);
}

sub create_secret
{
my ($s) = @_;
my $b = &load_backend() || &error($text{'edit_ebackend'});
return $b eq 'swanctl' ? &create_swanctl_secret($s) : &create_stroke_secret($s);
}

sub delete_secret
{
my ($s) = @_;
my $b = &load_backend() || &error($text{'edit_ebackend'});
return $b eq 'swanctl' ? &delete_swanctl_secret($s) : &delete_stroke_secret($s);
}

# secure_secrets_file(file)
# Enforce 0600 root:root on anything holding key material.
#
# Called after EVERY write. read_file_lines/flush_file_lines create files with the
# process umask, which on a default Ubuntu box is 0022 -- so a freshly created
# ipsec.secrets or conf.d fragment would be world-readable, with every PSK in it.
sub secure_secrets_file
{
my ($file) = @_;
return if (!-e $file);
&set_ownership_permissions(0, 0, 0600, $file);
}

# secret_types()
# [ value, label ] for the type chooser. swanctl models more of these than stroke can
# express; the editor offers what the current backend actually supports.
sub secret_types
{
my $b = &detect_backend();
my @t = ( [ 'psk', $text{'sec_tpsk'} ], [ 'eap', $text{'sec_teap'} ],
	  [ 'xauth', $text{'sec_txauth'} ] );
push(@t, [ 'ntlm', $text{'sec_tntlm'} ]) if ($b eq 'swanctl');
push(@t, [ $b eq 'swanctl' ? 'private' : 'rsa', $text{'sec_tkey'} ]);
return @t;
}

# generate_psk([bytes])
# A random pre-shared key, base64 of /dev/urandom.
#
# Exists because the alternative is a human typing one, and humans type "test123". 32
# bytes is comfortably beyond what IKEv2's PRF can benefit from.
sub generate_psk
{
my ($bytes) = @_;
$bytes ||= 32;
my $fh;
open($fh, "<", "/dev/urandom") || &error($text{'sec_erandom'});
binmode($fh);
my $buf;
read($fh, $buf, $bytes) == $bytes || &error($text{'sec_erandom'});
close($fh);
eval "use MIME::Base64";
my $b64 = $@ ? unpack("H*", $buf) : MIME::Base64::encode_base64($buf, "");
$b64 =~ s/\s//g;
return $b64;
}

# ---------------------------------------------------------------------------
# A tunnel's pre-shared key
#
# The PSK is a secret, stored separately from the tunnel (its own ACL, masked, 0600). But
# picking "pre-shared key" as the auth method with no way to enter the key is a dead end,
# so the tunnel editor offers an inline field. These helpers back that field. The ACL
# boundary is NOT relaxed here: every caller that writes must first check
# $access{'secrets'} == 2 -- these functions do the plumbing, not the authorization.
# ---------------------------------------------------------------------------

# tunnel_identities(&tunnel)
# The IKE identities a PSK secret for this tunnel must match: the local and remote
# identity each peer presents. An explicit id is used if set, otherwise the endpoint
# address (charon derives the identity from the address when no id is given). %any and
# %defaultroute are not usable identities and are dropped.
sub tunnel_identities
{
my ($t) = @_;
my @ids;
foreach my $side ('local', 'remote') {
	my $s = $t->{$side};
	my $id = $s->{'auths'}->[0]->{'id'};
	$id = $s->{'addrs'} if (!defined($id) || $id eq '');
	next if (!defined($id) || $id eq '' || $id =~ /^%(any|defaultroute)$/i);
	push(@ids, $id);
	}
return @ids;
}

# find_tunnel_psk(&ids)
# The existing PSK secret whose identity set EXACTLY equals this tunnel's, or undef.
# Exact match in both directions so an unrelated key (different or partial ids) is never
# treated as this tunnel's and never clobbered.
sub find_tunnel_psk
{
my ($ids) = @_;
my %want = map { $_ => 1 } @$ids;
my $n = scalar(@$ids);
return undef if (!$n);
foreach my $s (&list_secrets_all()) {
	next if ($s->{'type'} ne 'psk');
	my @have = @{$s->{'ids'} || []};
	next if (scalar(@have) != $n);
	my $match = 1;
	foreach my $h (@have) { $match = 0, last if (!$want{$h}); }
	return $s if ($match);
	}
return undef;
}

# set_tunnel_psk(&tunnel, plaintext)
# Create or update the PSK secret for this tunnel. Updates an existing match in place
# (no duplicate); otherwise creates one with the tunnel's identities.
#
# THE CALLER MUST HAVE ALREADY CHECKED $access{'secrets'} == 2. This writes key material.
sub set_tunnel_psk
{
my ($t, $plain) = @_;
$plain =~ s/^\s+|\s+$//g;
return 0 if ($plain eq '');
my @ids = &tunnel_identities($t);
@ids || &error($text{'psk_enoid'});
# ipsec.secrets and swanctl values are whitespace-delimited; quote if needed.
my $val = $plain =~ /\s/ && $plain !~ /^"/ ? '"'.$plain.'"' : $plain;
my $existing = &find_tunnel_psk(\@ids);
if ($existing) {
	$existing->{'secret'} = $val;
	&save_secret($existing);
	}
else {
	&create_secret({ 'type' => 'psk', 'ids' => \@ids, 'secret' => $val });
	}
return 1;
}

# mask_secret(value)
# What a secret looks like when the viewer is not allowed to see it.
#
# The stock module prints every PSK in cleartext in its list view
# (ipsec/list_secrets.cgi:16-18) -- one page load exposes every key on the box, to anyone
# with read access to the module, in browser history and any logging proxy in between.
sub mask_secret
{
my ($v) = @_;
return "" if (!defined($v) || $v eq '');
return "<tt>&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;</tt>";
}

# ---------------------------------------------------------------------------
# Address pools
#
# swanctl-only. ipsec.conf has no pools section: rightsourceip= takes a subnet or range
# inline on the conn, or %poolname referring to a pool defined by the attr-sql plugin
# rather than in the file. So there is nothing for the stroke backend to manage here, and
# pools_supported() lets the UI say that instead of showing an empty list.
# ---------------------------------------------------------------------------

sub pools_supported
{
return (&detect_backend() || '') eq 'swanctl' ? 1 : 0;
}

sub list_pools
{
return ( ) if (!&pools_supported());
&load_backend();
return &list_swanctl_pools();
}

sub get_pool
{
my ($name) = @_;
return undef if (!&pools_supported());
&load_backend();
return &get_swanctl_pool($name);
}

sub save_pool
{
my ($p) = @_;
&pools_supported() || &error($text{'pool_ebackend'});
&load_backend();
return &save_swanctl_pool($p);
}

sub create_pool
{
my ($p) = @_;
&pools_supported() || &error($text{'pool_ebackend'});
&load_backend();
return &create_swanctl_pool($p);
}

sub delete_pool
{
my ($p) = @_;
&pools_supported() || &error($text{'pool_ebackend'});
&load_backend();
return &delete_swanctl_pool($p);
}

sub pool_users
{
my ($name) = @_;
return ( ) if (!&pools_supported());
&load_backend();
return &swanctl_pool_users($name);
}

# validate_pool_addrs(str)
# Error string, or undef.
#
# swanctl.conf(5): "Accepts a single CIDR subnet defining the pool to allocate addresses
# from or an address range (<from>-<to>)". Two different forms -- validate_subnet only
# knows the first, so a perfectly legal range would be rejected as a bad subnet.
sub validate_pool_addrs
{
my ($s) = @_;
$s =~ s/^\s+|\s+$//g;
return $text{'pool_eaddrs'} if ($s eq '');
if ($s =~ /^([^-]+)-(.+)$/) {
	# from-to range. Both ends must be addresses, and of the same family.
	my ($from, $to) = ($1, $2);
	$from =~ s/\s+$//; $to =~ s/^\s+//;
	my $f4 = &check_ipaddress($from); my $t4 = &check_ipaddress($to);
	my $f6 = &check_ip6address($from); my $t6 = &check_ip6address($to);
	return &text('pool_erange', &html_escape($s)) if (!($f4 && $t4) && !($f6 && $t6));
	return undef;
	}
# otherwise a CIDR subnet, IPv4 or IPv6
return &validate_subnet($s);
}

# valid_pool_name(name)
sub valid_pool_name
{
my ($name) = @_;
defined($name) && $name ne '' || &error($text{'pool_ename'});
# Same character class the swanctl grammar allows for a section name, minus the
# characters that would need quoting. The name is written straight into the config.
$name =~ /^[A-Za-z0-9][A-Za-z0-9_.\-]*$/ || &error($text{'pool_ename'});
return $name;
}

# ---------------------------------------------------------------------------
# Raw configuration files
#
# Same rule as the certificate directories: an explicit ALLOW-LIST, never a path taken
# from %in. The raw editor writes as root, so "which file?" coming from the request would
# be an arbitrary-file-write primitive. The stock module's export.cgi does exactly that
# (it writes to $in{'file'} verbatim); this module does not.
# ---------------------------------------------------------------------------

# raw_files()
# ( { 'key' => 'ipsec_conf', 'path' => '/etc/ipsec.conf', 'desc' => '..',
#     'secret' => 0 }, ... ) for the current backend.
sub raw_files
{
my $b = &detect_backend() || return ( );
my @rv;
if ($b eq 'swanctl') {
	push(@rv, { 'key' => 'swanctl_conf', 'path' => $config{'swanctl_conf'},
		    'desc' => $text{'raw_fswanctl'}, 'secret' => 1 });
	foreach my $f (sort glob($config{'swanctl_dir'}."/conf.d/*.conf")) {
		# conf.d fragments can hold secrets{} blocks too.
		push(@rv, { 'key' => 'confd:'.$f, 'path' => $f,
			    'desc' => &text('raw_fconfd', &html_escape($f)), 'secret' => 1 });
		}
	}
else {
	push(@rv, { 'key' => 'ipsec_conf', 'path' => $config{'ipsec_conf'},
		    'desc' => $text{'raw_fipsec'}, 'secret' => 0 });
	push(@rv, { 'key' => 'ipsec_secrets', 'path' => $config{'ipsec_secrets'},
		    'desc' => $text{'raw_fsecrets'}, 'secret' => 1 });
	}
push(@rv, { 'key' => 'strongswan_conf', 'path' => $config{'strongswan_conf'},
	    'desc' => $text{'raw_fstrongswan'}, 'secret' => 0 });
return grep { $_->{'path'} && -e $_->{'path'} } @rv;
}

# raw_file_by_key(key)
# Resolves a key from %in to a file, or errors. The key must name an entry raw_files()
# actually produced -- nothing from the request reaches the filesystem.
sub raw_file_by_key
{
my ($key) = @_;
defined($key) && $key ne '' || &error($text{'raw_efile'});
my ($f) = grep { $_->{'key'} eq $key } &raw_files();
$f || &error($text{'raw_efile'});
# A file that may contain key material needs the secrets right on top of the raw right.
if ($f->{'secret'} && $access{'secrets'} != 2) {
	&error($text{'raw_esecret'});
	}
return $f;
}

# check_raw_syntax(&file, path)
# Parses a candidate config file. Returns an error string, or undef.
#
# charon validates configuration when it LOADS, not when it starts, so a broken file does
# not announce itself: the daemon comes up fine and the tunnel simply is not there. Better
# to refuse the save while the user is still looking at the textarea that caused it.
sub check_raw_syntax
{
my ($f, $path) = @_;
my $b = &detect_backend();
&load_backend($b);

# strongswan.conf uses the same nested-brace grammar as swanctl.conf, whichever backend
# is in use, so it is parsed with the swanctl parser regardless.
if ($f->{'key'} eq 'strongswan_conf' || $b eq 'swanctl') {
	if (!defined(&parse_swanctl)) {
		do './swanctl-parse-lib.pl';
		return &text('raw_eparse', "$@") if ($@);
		}
	my $tree = eval { &parse_swanctl($path) };
	return &text('raw_eparse', &html_escape("$@")) if ($@);
	return &text('raw_eparse', $text{'raw_enothing'}) if (!$tree);
	# Braces must balance, or the parser has silently swallowed the rest of the file.
	my $txt = &read_file_contents($path);
	my $o = ($txt =~ tr/{/{/); my $c = ($txt =~ tr/}/}/);
	return &text('raw_ebraces', $o, $c) if ($o != $c);
	return undef;
	}

# ipsec.secrets has no structure worth checking beyond what the parser tolerates.
return undef if ($f->{'key'} eq 'ipsec_secrets');

# ipsec.conf: every non-blank line must be a section header or an indented directive.
my $lref = &read_file_lines($path, 1);
my $lnum = 0;
my $sect = 0;
foreach my $l (@$lref) {
	$lnum++;
	my $s = $l;
	$s =~ s/#.*$//;
	next if ($s !~ /\S/);
	if ($s =~ /^\s*(conn|config|ca)\s+\S/) { $sect = 1; next; }
	next if ($s =~ /^\s*include\s+\S/);
	if ($s =~ /^\s+[^=\s]+\s*=/) {
		# A directive before any section header belongs to nothing.
		return &text('raw_eorphan', $lnum) if (!$sect);
		next;
		}
	return &text('raw_eline', $lnum, "<tt>".&html_escape($l)."</tt>");
	}
return undef;
}

# valid_tunnel_name(name)
# Returns the name if it is a tunnel that actually exists in the configuration, or errors.
#
# This is the command-injection guard for up.cgi / down.cgi, where the name reaches
# `ipsec auto --up <name>` and `swanctl --initiate --child <name>`. It is an ALLOW-LIST:
# the value must match a connection we parsed out of the config file, not merely look
# harmless. The stock module does the same (ipsec/up.cgi:11-16) and it is the right call --
# quotemeta alone protects the shell but would still happily pass an attacker-chosen
# argument to the daemon.
sub valid_tunnel_name
{
my ($name) = @_;
defined($name) && $name ne '' || &error($text{'up_ename'});
my %ok = map { $_->{'name'}, 1 } grep { $_->{'kind'} ne 'default' } &list_tunnels();
$ok{$name} || &error($text{'up_ename'});
return $name;
}

# tunnel_summary(&tunnel, side)
# Short "addr [id]" description of one end, for the tunnel list.
sub tunnel_summary
{
my ($t, $side) = @_;
my $s = $t->{$side};
my $a = $s->{'addrs'};
# Escape the real address, but never the $text placeholder -- tun_any is itself markup,
# and escaping it would render a literal "<i>any</i>" in the table.
$a = (!defined($a) || $a eq '' || $a eq '%any') ? $text{'tun_any'} : &html_escape($a);
my $id = $s->{'auths'}->[0]->{'id'};
return $a.($id ? " <small>[".&html_escape($id)."]</small>" : "");
}

# tunnel_ts(&tunnel, which)
# Traffic selectors of the first child, comma-joined.
sub tunnel_ts
{
my ($t, $which) = @_;
my $c = $t->{'children'}->[0] || return "";
my @ts = @{$c->{$which} || []};
return @ts ? &html_escape(join(", ", @ts)) : "<i>".$text{'tun_nots'}."</i>";
}

# tunnel_auth_label(&tunnel)
# "psk" / "pubkey + eap-mschapv2" etc, describing both sides' auth rounds.
sub tunnel_auth_label
{
my ($t) = @_;
my @a;
foreach my $side ('local', 'remote') {
	foreach my $r (@{$t->{$side}->{'auths'}}) {
		push(@a, $r->{'auth'}) if ($r->{'auth'});
		}
	}
return "-" if (!@a);
my %u; @a = grep { !$u{$_}++ } @a;
return &html_escape(join(" + ", @a));
}

1;
