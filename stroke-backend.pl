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
#     'lines'  => { 'left' => [ 12 ], ... },      # ALL source lines for each directive:
#                                                 # a key may legally repeat (also=), and
#                                                 # the writer must be able to remove every
#                                                 # line it owns, not just the last one.
#     'indent' => "\t",                           # the body's own indent, for new lines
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
	elsif ($l =~ /^(\s+)([^= ]+)\s*=\s*"([^"]*)"/ ||
	       $l =~ /^(\s+)([^= ]+)\s*=\s*'([^']*)'/ ||
	       $l =~ /^(\s+)([^= ]+)\s*=\s*(.*?)\s*$/) {
		# A directive inside a section. ipsec.conf is indentation-scoped: directives
		# are indented, section headers are not.
		my ($ind, $k, $v) = ($1, lc($2), $3);
		if ($sect) {
			if (exists($sect->{'values'}->{$k})) {
				$sect->{'values'}->{$k} .= "\0".$v;
				}
			else {
				$sect->{'values'}->{$k} = $v;
				push(@{$sect->{'order'}}, $k);
				}
			push(@{$sect->{'lines'}->{$k}}, $lnum);
			$sect->{'indent'} ||= $ind;
			$sect->{'eline'} = $lnum;
			}
		}
	elsif ($l =~ /^\s*(conn|config|ca)\s+(\S+)/) {
		$sect = { 'type' => $1, 'name' => $2,
			  'line' => $lnum, 'eline' => $lnum,
			  'file' => $file, 'index' => scalar(@rv),
			  'values' => { }, 'order' => [ ], 'lines' => { },
			  'indent' => undef };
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
my $margin = &parse_duration($eff->{'rekeymargin'} || $eff->{'margintime'} || '9m');
my $ikelife = &parse_duration($eff->{'ikelifetime'});
my $keylife = &parse_duration($eff->{'keylife'} || $eff->{'lifetime'});
$t->{'life_time'}  = &format_duration($ikelife);
$t->{'rekey_time'} = &format_duration(defined($ikelife) ? $ikelife - $margin : undef);
$t->{'child_life_time'}  = &format_duration($keylife);
$t->{'child_rekey_time'} = &format_duration(defined($keylife) ? $keylife - $margin : undef);
if ($eff->{'rekeyfuzz'} && $eff->{'rekeyfuzz'} =~ /^(\d+)%?$/) {
	# rekeyfuzz is a percentage OF the margin, expressed as rand_time in swanctl terms.
	$t->{'rand_time'} = &format_duration(int($margin * $1 / 100));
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
# Write path
#
# The rule that makes this module safe on a hand-tuned config: we only ever touch lines
# for directives the UI actually owns. Comments, ordering, includes, blank lines and every
# unmodelled directive are never regenerated -- they are simply not touched.
#
# The stock module does the opposite: conn_lines() (ipsec-lib.pl:112) rebuilds the whole
# conn body from a hash and sorts the keys alphabetically, so saving any field strips the
# conn's comments and reorders it.
# ---------------------------------------------------------------------------

# canonical_to_stroke(&tunnel)
# Maps the canonical model back to the ipsec.conf directives it owns.
# Returns a hashref of key => value; an undef/'' value means "remove this directive".
#
# Only keys the UI actually edits appear here. A key absent from this hash is never
# considered for writing at all, which is what protects the 'unknown' bucket.
sub canonical_to_stroke
{
my ($t) = @_;
my %v;

$v{'keyexchange'} = $t->{'version'} == 1 ? 'ikev1' :
		    $t->{'version'} == 2 ? 'ikev2' : undef;

foreach my $pair ([ 'local', 'left' ], [ 'remote', 'right' ]) {
	my ($side, $p) = @$pair;
	my $s = $t->{$side};
	$v{$p} = $s->{'addrs'};
	$v{$p.'sourceip'} = $s->{'sourceip'};

	# ipsec.conf has exactly two auth slots per side; swanctl allows N rounds.
	# Refuse rather than silently drop a round.
	my @a = @{$s->{'auths'} || []};
	if (@a > 2) {
		&error(&text('stroke_eauthrounds', scalar(@a), $t->{'name'}));
		}
	$v{$p.'id'}    = $a[0] ? $a[0]->{'id'} : undef;
	$v{$p.'auth'}  = $a[0] ? $a[0]->{'auth'} : undef;
	$v{$p.'auth2'} = $a[1] ? $a[1]->{'auth'} : undef;
	$v{$p.'cert'}  = $a[0] && @{$a[0]->{'certs'}||[]}
			   ? join(",", @{$a[0]->{'certs'}}) : undef;
	$v{$p.'ca'}    = $a[0] && @{$a[0]->{'cacerts'}||[]}
			   ? join(",", @{$a[0]->{'cacerts'}}) : undef;
	}

# An ipsec.conf conn IS one traffic-selector pair. swanctl allows N children, so this is
# the one conversion that genuinely cannot round-trip; refuse rather than lose a child.
my @ch = @{$t->{'children'} || []};
if (@ch > 1) {
	&error(&text('stroke_echildren', scalar(@ch), $t->{'name'}));
	}
if (my $c = $ch[0]) {
	$v{'leftsubnet'}  = @{$c->{'local_ts'}||[]}  ? join(",", @{$c->{'local_ts'}})  : undef;
	$v{'rightsubnet'} = @{$c->{'remote_ts'}||[]} ? join(",", @{$c->{'remote_ts'}}) : undef;
	$v{'type'} = $c->{'mode'} && $c->{'mode'} ne 'tunnel' ? $c->{'mode'} : undef;
	$v{'auto'} = $c->{'start_action'} eq 'start' ? 'start' :
		     $c->{'start_action'} eq 'trap'  ? 'route' : 'add';
	$v{'dpdaction'} = $c->{'dpd_action'};
	# swanctl is strict by default; stroke marks strict with a trailing '!'.
	$v{'esp'} = @{$c->{'esp_proposals'}||[]}
		      ? join(",", @{$c->{'esp_proposals'}}).($c->{'strict'} ? "!" : "")
		      : undef;
	}
$v{'ike'} = @{$t->{'proposals'}||[]}
	      ? join(",", @{$t->{'proposals'}}).($t->{'ike_strict'} ? "!" : "")
	      : undef;

# --- Lifetimes: invert the read-side conversion. ---
# The model holds swanctl semantics (rekey_time = soft rekey point, life_time = hard
# limit). ipsec.conf wants the hard limit plus a margin, so margin = life - rekey.
my $ike_life  = &parse_duration($t->{'life_time'});
my $ike_rekey = &parse_duration($t->{'rekey_time'});
$v{'ikelifetime'} = &format_duration($ike_life);
my $ch_life  = &parse_duration($t->{'child_life_time'});
my $ch_rekey = &parse_duration($t->{'child_rekey_time'});
$v{'keylife'} = &format_duration($ch_life);
# rekeymargin is a single conn-wide value in ipsec.conf but the model tracks a rekey point
# per SA type. Derive it from the child where possible (that is the one that rekeys most
# often), else from the IKE SA.
my $margin = defined($ch_life) && defined($ch_rekey) ? $ch_life - $ch_rekey :
	     defined($ike_life) && defined($ike_rekey) ? $ike_life - $ike_rekey : undef;
$v{'rekeymargin'} = &format_duration($margin);
if (defined($t->{'rand_time'}) && defined($margin) && $margin > 0) {
	$v{'rekeyfuzz'} = int(&parse_duration($t->{'rand_time'}) * 100 / $margin)."%";
	}

$v{'dpddelay'} = $t->{'dpd_delay'};
$v{'dpdtimeout'} = $t->{'dpd_timeout'};
$v{'mobike'} = defined($t->{'mobike'}) ? ($t->{'mobike'} ? 'yes' : 'no') : undef;
$v{'forceencaps'} = defined($t->{'encap'}) ? ($t->{'encap'} ? 'yes' : 'no') : undef;

return \%v;
}

# save_stroke_tunnel(&tunnel)
# Writes a canonical tunnel back to ipsec.conf by splicing only the lines it owns.
sub save_stroke_tunnel
{
my ($t) = @_;
my $sect = $t->{'raw'} || &error("save_stroke_tunnel: no raw section");
my $conf = &get_stroke_config();
# Re-resolve from the file as it is NOW, not from whatever the UI was rendered against.
my ($fresh) = grep { $_->{'type'} eq 'conn' && $_->{'name'} eq $sect->{'name'} } @$conf;
$fresh ||= $sect;

# Diff SEMANTICALLY, not key-by-key.
#
# The read path normalises: authby=secret becomes psk auth rounds on both sides, a missing
# type= becomes mode 'tunnel', and so on. A key-by-key diff against the raw directives
# therefore sees "leftauth is not present but the model says psk" and helpfully adds
# leftauth=psk -- rewriting the user's config on a save that changed nothing.
#
# So: render the CURRENT file through the same canonical->directives function as the
# desired state, and compare those. Any field whose meaning is unchanged is not touched,
# no matter which directive spelled it.
my $cur = &stroke_to_canonical($conf, $fresh);
my $new = &canonical_to_stroke($t);
my $old = &canonical_to_stroke($cur);

my @set;    # [ lineno, key, value ]
my @del;    # lineno
my @add;    # [ key, value ]
my %writing;

my $same = sub {
	my ($a, $b) = @_;
	return 1 if (!defined($a) && !defined($b));
	return 0 if (!defined($a) || !defined($b));
	return $a eq $b;
	};

foreach my $k (keys %$new) {
	my $nv = $new->{$k};
	$nv = undef if (defined($nv) && $nv eq '');
	# Semantically unchanged -> leave the file alone entirely.
	next if ($same->($nv, $old->{$k}));

	my $owns = exists($fresh->{'values'}->{$k});
	my @lines = @{$fresh->{'lines'}->{$k} || []};

	if (!defined($nv)) {
		# Cleared. Only remove a directive this conn actually owns -- if the value
		# came from %default or also=, there is nothing here to remove.
		push(@del, @lines) if ($owns);
		next;
		}
	$writing{$k} = 1;
	if ($owns) {
		# Replace the first line; drop any extra lines for a repeated key.
		push(@set, [ $lines[0], $k, $nv ]);
		push(@del, @lines[1 .. $#lines]) if (@lines > 1);
		next;
		}
	# Not owned: the value is inherited from %default / also=, and the user has
	# changed it, so materialise an override here.
	#
	# No "is it still equal to the inherited value?" guard is needed: $old is itself
	# the rendered EFFECTIVE state, so reaching this line already proves $nv differs
	# from what would be inherited. (A guard here was tried; mutation-testing showed
	# it could never fire.)
	push(@add, [ $k, $nv ]);
	}

# authby= is the legacy way to spell both sides' auth at once. Once we write an explicit
# leftauth/rightauth, leaving authby in place would leave the conn saying two different
# things about the same setting.
if (($writing{'leftauth'} || $writing{'rightauth'}) &&
    exists($fresh->{'values'}->{'authby'})) {
	push(@del, @{$fresh->{'lines'}->{'authby'}});
	}

return 0 if (!@set && !@del && !@add);

my $lref = &read_file_lines($sect->{'file'});
my $ind = $fresh->{'indent'} || "\t";

# In-place replacements first: they do not move any line numbers.
foreach my $s (@set) {
	my ($ln, $k, $nv) = @$s;
	my $old = $lref->[$ln];
	my ($oind) = $old =~ /^(\s*)/;
	my $line = $oind.$k."=".&stroke_quote($nv);
	# Keep any trailing comment that was on the directive's line.
	if ($old =~ /(\s+#.*)$/) { $line .= $1; }
	$lref->[$ln] = $line;
	}

# Additions go at the end of the conn body, before any deletions shift things.
foreach my $a (@add) {
	splice(@$lref, $fresh->{'eline'} + 1, 0, $ind.$a->[0]."=".&stroke_quote($a->[1]));
	$fresh->{'eline'}++;
	}

# Deletions last, highest line first, so earlier indices stay valid.
foreach my $ln (sort { $b <=> $a } @del) {
	splice(@$lref, $ln, 1);
	}

&flush_file_lines($sect->{'file'});
return 1;
}

# create_stroke_tunnel(&tunnel)
# Appends a new conn to ipsec.conf.
sub create_stroke_tunnel
{
my ($t) = @_;
my $file = $config{'ipsec_conf'};
my $v = &canonical_to_stroke($t);
my $lref = &read_file_lines($file);
push(@$lref, "") if (@$lref && $lref->[$#$lref] =~ /\S/);
push(@$lref, "conn ".$t->{'name'});
# Emit in a stable, human-sensible order rather than hash order, so a generated conn
# reads like a hand-written one. Anything not listed follows, sorted.
my @order = qw(also keyexchange left leftid leftsubnet leftauth leftauth2 leftcert
	       leftca leftsourceip right rightid rightsubnet rightauth rightauth2
	       rightcert rightca rightsourceip type ike esp ikelifetime keylife
	       rekeymargin rekeyfuzz dpdaction dpddelay dpdtimeout mobike forceencaps
	       auto);
my %seen;
foreach my $k (@order, sort keys %$v) {
	next if ($seen{$k}++);
	next if (!defined($v->{$k}) || $v->{$k} eq '');
	push(@$lref, "\t".$k."=".&stroke_quote($v->{$k}));
	}
&flush_file_lines($file);
return 1;
}

# delete_stroke_tunnel(&tunnel)
# Removes a conn's own lines. Comments immediately above the conn header are left alone:
# they may belong to the conn, but they may equally be a section banner for what follows,
# and guessing wrong destroys the user's notes. Leaving a stray comment is recoverable;
# eating one is not.
sub delete_stroke_tunnel
{
my ($t) = @_;
my $sect = $t->{'raw'} || &error("delete_stroke_tunnel: no raw section");
my $lref = &read_file_lines($sect->{'file'});
splice(@$lref, $sect->{'line'}, $sect->{'eline'} - $sect->{'line'} + 1);
&flush_file_lines($sect->{'file'});
return 1;
}

# stroke_apply_config()
# `ipsec reload` re-reads ipsec.conf without dropping established SAs. `ipsec restart`
# would drop every tunnel on the box; that belongs behind a clearly-labelled Restart
# button, not an Apply.
sub stroke_apply_config
{
my $out = &backquote_logged("$config{'ipsec_cmd'} reload 2>&1");
return $? ? "<pre>".&html_escape($out)."</pre>" : undef;
}

# stroke_quote(value)
# ipsec.conf needs quotes around values containing whitespace.
sub stroke_quote
{
my ($v) = @_;
return $v =~ /\s/ && $v !~ /^"/ ? '"'.$v.'"' : $v;
}

# save_stroke_secret(&secret)
# Rewrites one entry in ipsec.secrets in place.
sub save_stroke_secret
{
my ($s) = @_;
defined($s->{'line'}) || &error("save_stroke_secret: no line");
my $lref = &read_file_lines($config{'ipsec_secrets'});
my @new = &stroke_secret_lines($s);
my $old = $s->{'eline'} - $s->{'line'} + 1;
splice(@$lref, $s->{'line'}, $old, @new);
&flush_file_lines($config{'ipsec_secrets'});
&secure_secrets_file($config{'ipsec_secrets'});
return 1;
}

# create_stroke_secret(&secret)
sub create_stroke_secret
{
my ($s) = @_;
my $lref = &read_file_lines($config{'ipsec_secrets'});
push(@$lref, &stroke_secret_lines($s));
&flush_file_lines($config{'ipsec_secrets'});
&secure_secrets_file($config{'ipsec_secrets'});
return 1;
}

# delete_stroke_secret(&secret)
sub delete_stroke_secret
{
my ($s) = @_;
defined($s->{'line'}) || &error("delete_stroke_secret: no line");
my $lref = &read_file_lines($config{'ipsec_secrets'});
splice(@$lref, $s->{'line'}, $s->{'eline'} - $s->{'line'} + 1);
&flush_file_lines($config{'ipsec_secrets'});
return 1;
}

# stroke_secret_lines(&secret)
# "ids : TYPE value". An entry with no ids matches any peer, and is written as ": PSK x".
sub stroke_secret_lines
{
my ($s) = @_;
my $ids = join(" ", @{$s->{'ids'} || []});
my $val = $s->{'type'} eq 'rsa' && $s->{'file'} ? $s->{'file'} : $s->{'secret'};
return ( ($ids ne '' ? $ids." " : "").": ".uc($s->{'type'})." ".$val );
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
	# Unlike swanctl, ipsec status puts the age inline -- "ESTABLISHED 5 minutes ago" --
	# so it comes out of the same text as the rest of the line.
	if ($l =~ /^\s*(\S+)\[(\d+)\]:\s+(\S+)\s*(.*)$/) {
		push(@rv, { 'conn' => $1, 'uniqueid' => $2,
			    'state' => uc($3), 'info' => $4, 'child' => 0,
			    'age' => $4 =~ /^(.*?)\s+ago\b/ ? &parse_ago($1) : undef });
		}
	# e.g.  net-net{1}: INSTALLED, TUNNEL, ...
	elsif ($l =~ /^\s*(\S+)\{(\d+)\}:\s+(\S+),?\s*(.*)$/) {
		push(@rv, { 'conn' => $1, 'uniqueid' => $2,
			    'state' => uc($3), 'info' => $4, 'child' => 1,
			    'age' => $4 =~ /^(.*?)\s+ago\b/ ? &parse_ago($1) : undef });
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
