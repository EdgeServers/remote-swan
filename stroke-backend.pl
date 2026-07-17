# stroke-backend.pl
# Legacy backend: /etc/ipsec.conf + /etc/ipsec.secrets, driven by the `ipsec` command.
#
# The config parser is adapted from /usr/share/webmin/ipsec/ipsec-lib.pl (get_config,
# list_secrets and friends), which is the one genuinely reusable part of the stock module.
# Changes made while porting, all deliberate:
#
#   * `local` -> `my`, and the parse no longer relies on package globals.
#   * ipsec-lib.pl:369 reads `$lines[$#rv]`, but @rv does not exist in list_secrets()'s
#     scope. This is NOT the live bug it looks like: $#rv on an empty array is -1, and
#     $lines[-1] is Perl's last element -- i.e. exactly what was intended. It only
#     misbehaves if @rv is ever non-empty at that point (verified: with @rv holding 1
#     element the continuation lands on the FIRST secret instead of the last). It is a
#     latent bug that works by accident. Ported as $lines[$#lines], which is correct
#     unconditionally.
#   * ipsec-lib.pl:287's version regex is not reused at all -- see get_strongswan_version()
#     in remotswan-lib.pl for why.
#   * conn_lines()-style regeneration is NOT ported. That is the routine that alphabetically
#     re-sorts each conn body and strips its comments on save. Writes (Phase 5) splice.

# get_stroke_config([file])
# Returns an arrayref of section nodes parsed from ipsec.conf.
#   { 'type' => 'conn'|'config'|'ca', 'name' => 'net-net',
#     'values' => { 'left' => '1.2.3.4', ... },   # multi-valued keys joined with \0
#     'order'  => [ 'left', 'right', ... ],       # source order, for stable rewrites
#     'lines'  => { 'left' => 12, ... },          # per-directive line number
#     'line' => 10, 'eline' => 20, 'file' => '/etc/ipsec.conf' }
sub get_stroke_config
{
my ($file, $seen) = @_;
$file ||= $config{'ipsec_conf'};
$seen ||= { };
return [ ] if ($seen->{$file}++);          # include cycles are user-controlled
my @rv;
my $sect;
my $lnum = 0;
my $lref = &read_file_lines($file, 1);
foreach my $line (@$lref) {
	my $l = $line;
	$l =~ s/#.*$//;
	if ($l =~ /^\s*include\s+(\S+)/) {
		# Include paths are relative to the including file's directory.
		my $inc = $1;
		if ($inc !~ m{^/}) {
			my $dir = $file; $dir =~ s{/[^/]*$}{};
			$inc = "$dir/$inc";
			}
		foreach my $g (glob($inc)) {
			next if (!-f $g);
			push(@rv, @{&get_stroke_config($g, $seen)});
			}
		}
	elsif ($l =~ /^\s+([^= ]+)\s*=\s*"([^"]*)"/ ||
	       $l =~ /^\s+([^= ]+)\s*=\s*'([^']*)'/ ||
	       $l =~ /^\s+([^= ]+)\s*=\s*(.*?)\s*$/) {
		# A directive inside a section. ipsec.conf is indentation-scoped: directives
		# are indented, section headers are not.
		my ($k, $v) = (lc($1), $2);
		if ($sect) {
			if (exists($sect->{'values'}->{$k})) {
				$sect->{'values'}->{$k} .= "\0".$v;
				}
			else {
				$sect->{'values'}->{$k} = $v;
				push(@{$sect->{'order'}}, $k);
				}
			$sect->{'lines'}->{$k} = $lnum;
			$sect->{'eline'} = $lnum;
			}
		}
	elsif ($l =~ /^\s*(conn|config|ca)\s+(\S+)/) {
		$sect = { 'type' => $1, 'name' => $2,
			  'line' => $lnum, 'eline' => $lnum,
			  'file' => $file, 'index' => scalar(@rv),
			  'values' => { }, 'order' => [ ], 'lines' => { } };
		push(@rv, $sect);
		}
	$lnum++;
	}
return \@rv;
}

# stroke_effective(&conf, &sect)
# Resolves the effective value hash for a conn, applying `conn %default` and `also=`.
#
# Returns ( \%effective, \%inherited ) where %inherited maps key => source section name.
# The caller needs BOTH: the UI shows effective values (greyed when inherited), but the
# writer must only ever touch keys the conn defines itself. Writing an expanded value back
# would silently detach the conn from its defaults.
#
# ipsec-lib.pl:308 expand_conf() handles exactly one level of `also` and says so in a
# comment. We resolve recursively with a cycle guard instead.
sub stroke_effective
{
my ($conf, $sect, $seen, $depth) = @_;
$seen ||= { };
$depth ||= 0;
my (%eff, %inh);

# `conn %default` applies to every conn, and is the lowest-priority source.
if ($depth == 0 && $sect->{'type'} eq 'conn' && $sect->{'name'} ne '%default') {
	my ($def) = grep { $_->{'type'} eq 'conn' && $_->{'name'} eq '%default' } @$conf;
	if ($def) {
		my ($de) = &stroke_effective($conf, $def, $seen, $depth+1);
		foreach my $k (keys %$de) { $eff{$k} = $de->{$k}; $inh{$k} = '%default'; }
		}
	}

# `also=` pulls in another conn by name. Multiple `also` values are \0-joined.
return (\%eff, \%inh) if ($seen->{$sect->{'name'}}++ || $depth > 10);
foreach my $a (split(/\0/, $sect->{'values'}->{'also'} || '')) {
	my ($other) = grep { $_->{'type'} eq 'conn' && $_->{'name'} eq $a } @$conf;
	next if (!$other);
	my ($oe) = &stroke_effective($conf, $other, $seen, $depth+1);
	foreach my $k (keys %$oe) { $eff{$k} = $oe->{$k}; $inh{$k} = $a; }
	}

# The conn's own directives win over anything inherited.
foreach my $k (keys %{$sect->{'values'}}) {
	next if ($k eq 'also');
	$eff{$k} = $sect->{'values'}->{$k};
	delete $inh{$k};
	}
return (\%eff, \%inh);
}

# ---------------------------------------------------------------------------
# Duration handling
#
# ipsec.conf and swanctl.conf both accept s/m/h/d suffixes, bare = seconds. We keep the
# original string wherever possible: normalising "4h" to "14400" would produce spurious
# diffs on every save.
# ---------------------------------------------------------------------------

# stroke_secs(str) -> seconds, or undef
sub stroke_secs
{
my ($s) = @_;
return undef if (!defined($s) || $s !~ /^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$/i);
my ($n, $u) = ($1, lc($2));
return int($n * ($u eq 'm' ? 60 : $u eq 'h' ? 3600 : $u eq 'd' ? 86400 : 1));
}

# stroke_fmt_secs(seconds) -> compact string using the largest exact unit
sub stroke_fmt_secs
{
my ($n) = @_;
return undef if (!defined($n));
return ($n % 86400 == 0 && $n) ? ($n/86400)."d" :
       ($n % 3600 == 0 && $n)  ? ($n/3600)."h"  :
       ($n % 60 == 0 && $n)    ? ($n/60)."m"    : $n."s";
}

# ---------------------------------------------------------------------------
# Canonical model
# ---------------------------------------------------------------------------

# Directives the canonical model understands. Anything NOT in here is preserved verbatim
# in the tunnel's 'unknown' bucket and never touched on disk.
@stroke_known = qw(left right leftid rightid leftsubnet rightsubnet leftauth rightauth
		   leftauth2 rightauth2 leftcert rightcert leftca rightca
		   leftsourceip rightsourceip leftsendcert
		   keyexchange auto type ike esp authby also
		   ikelifetime keylife lifetime rekeymargin margintime rekeyfuzz
		   dpdaction dpddelay dpdtimeout mobike forceencaps
		   leftfirewall rightfirewall installpolicy closeaction
		   leftupdown rightupdown aggressive fragmentation);

# stroke_auth_list(&eff, side)
# Builds the ordered auth-round list for one side.
#
# swanctl allows N auth rounds (local-1, local-2, ...); ipsec.conf has exactly two slots,
# leftauth= and leftauth2=. The canonical model uses a list so the two backends share a
# shape -- the stroke writer errors out if asked to emit more than 2.
sub stroke_auth_list
{
my ($eff, $side) = @_;
my @rv;
my $authby = $eff->{'authby'};
foreach my $slot ('', '2') {
	my $a = $eff->{$side.'auth'.$slot};
	if (!defined($a) && $slot eq '' && defined($authby)) {
		# Old-style authby=secret|rsasig applies to both sides at once.
		$a = $authby =~ /^(secret|psk)$/i ? 'psk' :
		     $authby =~ /^(rsasig|pubkey|ecdsasig)$/i ? 'pubkey' : $authby;
		}
	next if (!defined($a) || $a eq '');
	push(@rv, { 'auth' => lc($a),
		    'id' => $slot eq '' ? $eff->{$side.'id'} : undef,
		    'certs' => [ grep { $_ ne '' }
				 split(/\0|\s*,\s*/, $eff->{$side.'cert'} || '') ],
		    'cacerts' => [ grep { $_ ne '' }
				   split(/\0|\s*,\s*/, $eff->{$side.'ca'} || '') ],
		    'eap_id' => undef });
	}
return \@rv;
}

# stroke_to_canonical(&conf, &sect)
# Maps one ipsec.conf conn to the canonical tunnel model.
sub stroke_to_canonical
{
my ($conf, $sect) = @_;
my ($eff, $inh) = &stroke_effective($conf, $sect);

my $t = { 'name' => $sect->{'name'},
	  'backend' => 'stroke',
	  'raw' => $sect,
	  'file' => $sect->{'file'},
	  'inherited' => $inh,
	  'unknown' => { } };

# Anything we do not model is recorded but left physically untouched on disk.
foreach my $k (keys %{$sect->{'values'}}) {
	$t->{'unknown'}->{$k} = $sect->{'values'}->{$k}
		if (!grep { $_ eq $k } @stroke_known);
	}

$t->{'kind'} = $sect->{'name'} eq '%default' ? 'default' :
	       (($eff->{'right'} || '') =~ /^%any$/i ||
		($eff->{'rightsourceip'} || '') ne '') ? 'roadwarrior' : 'site';

my $kx = lc($eff->{'keyexchange'} || '');
$t->{'version'} = $kx eq 'ikev1' ? 1 : $kx eq 'ikev2' ? 2 : 0;

$t->{'local'}  = { 'addrs' => $eff->{'left'},
		   'sourceip' => $eff->{'leftsourceip'},
		   'auths' => &stroke_auth_list($eff, 'left') };
$t->{'remote'} = { 'addrs' => $eff->{'right'},
		   'sourceip' => $eff->{'rightsourceip'},
		   'auths' => &stroke_auth_list($eff, 'right') };

# An ipsec.conf conn is exactly ONE traffic-selector pair, so it maps to exactly one
# child. swanctl allows N children per connection, hence the list.
my $auto = lc($eff->{'auto'} || '');
my ($esp, $esp_strict) = &stroke_split_props($eff->{'esp'});
$t->{'children'} = [ { 'name' => $sect->{'name'},
		       'local_ts'  => [ grep { $_ ne '' }
					split(/\s*,\s*/, $eff->{'leftsubnet'} || '') ],
		       'remote_ts' => [ grep { $_ ne '' }
					split(/\s*,\s*/, $eff->{'rightsubnet'} || '') ],
		       'mode' => lc($eff->{'type'} || 'tunnel'),
		       'esp_proposals' => $esp,
		       'strict' => $esp_strict,
		       'start_action' => $auto eq 'start' ? 'start' :
					 $auto eq 'route' ? 'trap' : 'none',
		       'dpd_action' => lc($eff->{'dpdaction'} || ''),
		       'raw' => $sect } ];

my ($ike, $ike_strict) = &stroke_split_props($eff->{'ike'});
$t->{'proposals'} = $ike;
$t->{'ike_strict'} = $ike_strict;

# --- Lifetimes. This is the subtlest mapping in the whole module. ---
#
# ipsec.conf:  ikelifetime / keylife are HARD limits; rekeying happens at
#              (lifetime - rekeymargin), jittered by rekeyfuzz percent.
# swanctl:     rekey_time is the SOFT rekey point, life_time the hard limit,
#              rand_time the jitter.
#
# So keylife -> rekey_time is NOT a valid mapping: it would move the rekey point out to
# the hard expiry and silently change production rekey behaviour. Convert properly.
my $margin = &stroke_secs($eff->{'rekeymargin'} || $eff->{'margintime'} || '9m');
my $ikelife = &stroke_secs($eff->{'ikelifetime'});
my $keylife = &stroke_secs($eff->{'keylife'} || $eff->{'lifetime'});
$t->{'life_time'}  = &stroke_fmt_secs($ikelife);
$t->{'rekey_time'} = &stroke_fmt_secs(defined($ikelife) ? $ikelife - $margin : undef);
$t->{'child_life_time'}  = &stroke_fmt_secs($keylife);
$t->{'child_rekey_time'} = &stroke_fmt_secs(defined($keylife) ? $keylife - $margin : undef);
if ($eff->{'rekeyfuzz'} && $eff->{'rekeyfuzz'} =~ /^(\d+)%?$/) {
	# rekeyfuzz is a percentage OF the margin, expressed as rand_time in swanctl terms.
	$t->{'rand_time'} = &stroke_fmt_secs(int($margin * $1 / 100));
	}

$t->{'dpd_delay'} = $eff->{'dpddelay'};
$t->{'dpd_timeout'} = $eff->{'dpdtimeout'};
$t->{'mobike'} = &stroke_bool($eff->{'mobike'});
$t->{'encap'} = &stroke_bool($eff->{'forceencaps'});
$t->{'pools'} = [ ];
$t->{'vips'} = [ grep { $_ ne '' } split(/\s*,\s*/, $eff->{'leftsourceip'} || '') ];

return $t;
}

# stroke_split_props(str)
# "aes256-sha256-modp2048,aes128!" -> ([proposals], strict)
# A trailing '!' means strict (no fallback to defaults). swanctl inverts this: it is
# always strict unless 'default' is appended to the list.
sub stroke_split_props
{
my ($s) = @_;
return ([ ], 0) if (!defined($s) || $s eq '');
my $strict = ($s =~ s/!\s*$//) ? 1 : 0;
return ([ grep { $_ ne '' } split(/\s*,\s*/, $s) ], $strict);
}

sub stroke_bool
{
my ($v) = @_;
return undef if (!defined($v) || $v eq '');
return $v =~ /^(yes|1|true)$/i ? 1 : 0;
}

# list_stroke_tunnels()
# Every conn in ipsec.conf as canonical tunnels. `conn %default` is included only when
# the module config asks for it -- it is a defaults holder, not a real tunnel.
sub list_stroke_tunnels
{
my $conf = &get_stroke_config();
my @rv;
foreach my $s (@$conf) {
	next if ($s->{'type'} ne 'conn');
	next if ($s->{'name'} eq '%default' && !$config{'show_default_conn'});
	push(@rv, &stroke_to_canonical($conf, $s));
	}
return @rv;
}

# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------

# list_stroke_secrets()
# Parses ipsec.secrets. Entries are "ids : TYPE value", where a continuation line is
# recognised purely by indentation.
sub list_stroke_secrets
{
my @lines;
my $lnum = 0;
my $lref = &read_file_lines($config{'ipsec_secrets'}, 1);
foreach my $line (@$lref) {
	my $l = $line;
	$l =~ s/\r$//;
	$l =~ s/^\s*#.*$//;
	if ($l =~ /^(\S.*)$/) {
		push(@lines, { 'value' => $1, 'line' => $lnum, 'eline' => $lnum });
		}
	elsif ($l =~ /^\s+(.*\S)/ && @lines) {
		# ipsec-lib.pl:369 writes $lines[$#rv] here. See the note at the top of this
		# file: it works only because $#rv is -1. $#lines is correct unconditionally.
		$lines[$#lines]->{'value'} .= "\n".$1;
		$lines[$#lines]->{'eline'} = $lnum;
		}
	$lnum++;
	}

my @rv;
foreach my $l (@lines) {
	$l->{'value'} =~ /^([^:]*)\s*:\s+(\S+)\s+((?:.|\n)*)$/ || next;
	my ($ids, $type, $val) = ($1, $2, $3);
	$ids =~ s/\n/ /g;
	$ids =~ s/\s+$//;
	push(@rv, { 'type' => lc($type),
		    'ids' => [ grep { $_ ne '' } split(/\s+/, $ids) ],
		    'secret' => $val,
		    'line' => $l->{'line'},
		    'eline' => $l->{'eline'},
		    'file' => $config{'ipsec_secrets'},
		    'idx' => scalar(@rv) });
	}
return @rv;
}

# ---------------------------------------------------------------------------
# Status / control
# ---------------------------------------------------------------------------

# stroke_is_running()
# `ipsec status` exits 0 even when charon is not running, printing "not running" instead,
# so the exit code alone is not enough. The stock module gets this right (ipsec-lib.pl:132)
# and it is worth keeping.
sub stroke_is_running
{
my $out = &backquote_command("$config{'ipsec_cmd'} status 2>&1");
return 0 if ($?);
return $out =~ /not running|no connections/i ? 0 : 1;
}

# stroke_list_sas()
# Parses `ipsec status` into a list of established SAs.
#   { 'conn' => 'net-net', 'state' => 'ESTABLISHED', 'info' => '...' }
sub stroke_list_sas
{
my $out = &backquote_command("$config{'ipsec_cmd'} status 2>&1");
return ( ) if ($?);
my @rv;
foreach my $l (split(/\r?\n/, $out)) {
	# e.g.  net-net[1]: ESTABLISHED 5 minutes ago, 1.2.3.4[moon]...5.6.7.8[sun]
	if ($l =~ /^\s*(\S+)\[(\d+)\]:\s+(\S+)\s*(.*)$/) {
		push(@rv, { 'conn' => $1, 'uniqueid' => $2,
			    'state' => uc($3), 'info' => $4, 'child' => 0 });
		}
	# e.g.  net-net{1}: INSTALLED, TUNNEL, ...
	elsif ($l =~ /^\s*(\S+)\{(\d+)\}:\s+(\S+),?\s*(.*)$/) {
		push(@rv, { 'conn' => $1, 'uniqueid' => $2,
			    'state' => uc($3), 'info' => $4, 'child' => 1 });
		}
	}
return @rv;
}

# stroke_tunnel_status(name, &sas)
# Merges live SA state with config for one tunnel. Returns 'up', 'connecting', or 'down'.
sub stroke_tunnel_status
{
my ($name, $sas) = @_;
foreach my $s (@$sas) {
	next if ($s->{'conn'} ne $name);
	return 'up' if ($s->{'state'} =~ /ESTABLISHED|INSTALLED/);
	return 'connecting';
	}
return 'down';
}

1;
