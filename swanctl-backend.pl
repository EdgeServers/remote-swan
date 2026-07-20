# swanctl-backend.pl
# Modern backend: /etc/swanctl/swanctl.conf (+ conf.d/*.conf), driven by `swanctl`.
#
# Syntax lives in swanctl-parse-lib.pl; this file only maps the parse tree to and from the
# canonical model, and talks to the daemon.
#
# Two structural differences from stroke shape the whole file:
#
#   * A connection may have N children (traffic-selector pairs); ipsec.conf allows one.
#   * A side may have N authentication rounds, spelled as sections named local<suffix> /
#     remote<suffix> with an ARBITRARY suffix (swanctl.conf(5): "connections.<conn>.
#     local<suffix> -- Section for a local authentication round. Multiple rounds may be
#     defined to use IKEv2 RFC 4739 Multiple Authentication or IKEv1 XAuth"). ipsec.conf
#     has exactly two slots. The canonical model uses lists for both, so this backend is
#     lossless and the stroke writer is the one that has to refuse.

# The syntax layer. This backend is useless without it, so it loads it itself rather than
# relying on the caller: remotswan-lib's load_backend() pulls in only this file, and the
# test harness happened to load the parser by hand first -- which hid the missing
# dependency until the swanctl backend first ran for real.
do './swanctl-parse-lib.pl';
&error(&text('err_backendload', 'swanctl-parse-lib.pl', "$@")) if ($@);

# swanctl_addfile()
# The file new connections and secrets are written to, validated.
#
# AppArmor confines swanctl to reading /etc/swanctl/**, /etc/strongswan.conf and
# /etc/strongswan.d/** (/etc/apparmor.d/usr.sbin.swanctl, shipped by strongswan-swanctl).
# Verified from the kernel audit log -- as root, with the file world-readable:
#
#   apparmor="DENIED" operation="open" profile="/usr/sbin/swanctl"
#   name="/tmp/sw-confd/remotswan.conf" requested_mask="r" denied_mask="r" fsuid=0
#
# swanctl_addfile is a user-editable module setting. Pointed outside the swanctl
# directory, remotSwan would write the file, report success, and charon would silently
# never load it -- and swanctl's own error is the thoroughly misleading "failed to open
# config file", which points at permissions or a typo rather than at confinement.
#
# Checked here rather than only in config_post_save, because the setting can also be
# hand-edited into /etc/webmin/remotswan/config, and because this is where being wrong
# actually costs something.
sub swanctl_addfile
{
my $f = $config{'swanctl_addfile'} || $config{'swanctl_conf'};
my $dir = $config{'swanctl_dir'};
my $err = &check_swanctl_addfile($f, $dir);
$err && &error($err);
return $f;
}

# check_swanctl_addfile(file, dir)
# Error string, or undef. Split out so config_info.pl can reuse it.
sub check_swanctl_addfile
{
my ($f, $dir) = @_;
$dir ||= $config{'swanctl_dir'};
return $text{'sw_eaddfile_rel'} if ($f !~ m{^/});
# Compare canonical paths so /etc/swanctl/../tmp/x cannot pass a naive prefix test.
my $cf = &swanctl_canon($f);
my $cd = &swanctl_canon($dir);
$cd =~ s{/$}{};
return &text('sw_eaddfile_out', "<tt>".&html_escape($f)."</tt>",
	     "<tt>".&html_escape($dir)."</tt>")
	if ($cf !~ m{^\Q$cd\E/});
return undef;
}

# swanctl_canon(path)
# Textual canonicalisation: collapse //, resolve . and .. without touching the disk (the
# file may not exist yet, so abs_path is no use).
sub swanctl_canon
{
my ($p) = @_;
$p =~ s{/+}{/}g;
my @out;
foreach my $c (split(m{/}, $p, -1)) {
	next if ($c eq '.' || $c eq '');
	if ($c eq '..') { pop(@out); next; }
	push(@out, $c);
	}
return "/".join("/", @out);
}

# get_swanctl_config()
# Parses swanctl.conf and everything it includes.
sub get_swanctl_config
{
return &parse_swanctl($config{'swanctl_conf'});
}

# swanctl_sections(&nodes, name)
# All top-level sections with the given name, looking THROUGH include directives.
#
# strongswan.conf(5): "Sections loaded from included files extend previously loaded
# sections" and "settings are added relative to the section the include statement is in".
# So a `connections {}` in conf.d/foo.conf is part of the same logical connections
# section as the one in swanctl.conf -- but the parse tree keeps them separate, because
# each node has to remember the file and line it came from for the writer. Hence this
# merged view for reading.
sub swanctl_sections
{
my ($nodes, $name) = @_;
my @rv;
foreach my $n (@$nodes) {
	if ($n->{'type'} eq 'include') {
		push(@rv, &swanctl_sections($n->{'included'}, $name));
		}
	elsif ($n->{'section'} && $n->{'name'} eq $name) {
		push(@rv, $n);
		}
	}
return @rv;
}

# swanctl_conns(&tree)
# Every connection node, across swanctl.conf and its includes.
sub swanctl_conns
{
my ($tree) = @_;
my @rv;
foreach my $c (&swanctl_sections($tree, 'connections')) {
	push(@rv, grep { $_->{'section'} } @{$c->{'members'}});
	}
return @rv;
}

# swanctl_find_conn(&tree, name)
sub swanctl_find_conn
{
my ($tree, $name) = @_;
my ($c) = grep { $_->{'name'} eq $name } &swanctl_conns($tree);
return $c;
}

# swanctl_setting(&node, key)
# Value of an immediate child setting, or undef.
sub swanctl_setting
{
my ($node, $key) = @_;
foreach my $m (@{$node->{'members'} || []}) {
	next if ($m->{'section'});
	return $m->{'value'} if (defined($m->{'name'}) && $m->{'name'} eq $key);
	}
return undef;
}

# swanctl_subsection(&node, name)
sub swanctl_subsection
{
my ($node, $name) = @_;
foreach my $m (@{$node->{'members'} || []}) {
	return $m if ($m->{'section'} && defined($m->{'name'}) && $m->{'name'} eq $name);
	}
return undef;
}

# swanctl_auth_sections(&conn, side)
# The ordered authentication-round sections for one side.
#
# Order is load-bearing: swanctl.conf(5) says rounds are enumerated in the order they are
# defined, and it matters when `round` is not set. Sort so a bare 'local' comes first,
# then -1, -2, ... numerically -- 'local-10' must not sort before 'local-2'.
sub swanctl_auth_sections
{
my ($conn, $side) = @_;
my @s = grep { $_->{'section'} && $_->{'name'} =~ /^\Q$side\E(-.*)?$/ }
	     @{$conn->{'members'} || []};
return sort { my ($x) = $a->{'name'} =~ /-(.*)$/; my ($y) = $b->{'name'} =~ /-(.*)$/;
	      $x = '' if (!defined($x)); $y = '' if (!defined($y));
	      ($x =~ /^\d+$/ && $y =~ /^\d+$/) ? $x <=> $y : $x cmp $y } @s;
}

# swanctl_refs(&tree, &node)
# Resolves a section's ':' references into an ordered list of nodes it inherits from.
#
# strongswan.conf(5): "section := name : references { settings }", references are absolute
# names ("connections.conn-a"), inheritance is transitive, and values may be overridden.
# Evaluation is dynamic at runtime, so a reference may point forward or into another
# included file -- which is exactly why the parser records refs verbatim and resolution
# happens here, at read time, rather than being baked into the parse.
sub swanctl_resolve_ref
{
my ($tree, $absname) = @_;
my @path = split(/\./, $absname);
# References are absolute names rooted at the top level.
my $cur = [ map { $_->{'type'} eq 'include' ? @{$_->{'included'}} : ($_) } @$tree ];
my $found;
foreach my $p (@path) {
	$found = undef;
	foreach my $n (@$cur) {
		if ($n->{'section'} && defined($n->{'name'}) && $n->{'name'} eq $p) {
			$found = $n; last;
			}
		}
	return undef if (!$found);
	$cur = [ map { $_->{'type'} eq 'include' ? @{$_->{'included'}} : ($_) }
		     @{$found->{'members'} || []} ];
	}
return $found;
}

# swanctl_effective(&tree, &node, [&seen], [depth])
# ( \%settings, \%inherited ) for one section, applying ':' references.
# %inherited maps key => the reference it came from.
sub swanctl_effective
{
my ($tree, $node, $seen, $depth) = @_;
$seen ||= { };
$depth ||= 0;
my (%eff, %inh);
my $id = $node->{'file'}.":".$node->{'line'};
return (\%eff, \%inh) if ($seen->{$id}++ || $depth > 10);

# Referenced sections are applied left to right, then the section's own settings win.
foreach my $r (@{$node->{'refs'} || []}) {
	my $src = &swanctl_resolve_ref($tree, $r) || next;
	my ($se) = &swanctl_effective($tree, $src, $seen, $depth+1);
	foreach my $k (keys %$se) { $eff{$k} = $se->{$k}; $inh{$k} = $r; }
	}
foreach my $m (@{$node->{'members'} || []}) {
	next if ($m->{'section'} || !defined($m->{'name'}));
	$eff{$m->{'name'}} = $m->{'value'};
	delete $inh{$m->{'name'}};
	}
return (\%eff, \%inh);
}

# Settings the canonical model understands, per section type. Anything else is preserved
# verbatim in the 'unknown' bucket and never touched.
@swanctl_known_conn = qw(local_addrs remote_addrs local_port remote_port version
			 proposals rekey_time reauth_time over_time rand_time
			 dpd_delay dpd_timeout mobike encap pools vips
			 send_certreq send_cert unique keyingtries aggressive
			 fragmentation childless if_id_in if_id_out);
@swanctl_known_child = qw(local_ts remote_ts mode esp_proposals start_action
			  close_action dpd_action rekey_time life_time rand_time
			  updown hostaccess priority interface set_mark_in set_mark_out);
@swanctl_known_auth = qw(auth id eap_id aaa_id xauth_id certs cacerts pubkeys
			 revocation round groups);

# swanctl_auth_round(&tree, &sect)
sub swanctl_auth_round
{
my ($tree, $sect) = @_;
my ($eff) = &swanctl_effective($tree, $sect);
return { 'auth' => lc($eff->{'auth'} || ''),
	 'id' => $eff->{'id'},
	 'eap_id' => $eff->{'eap_id'},
	 'certs' => [ grep { $_ ne '' } split(/\s*,\s*/, $eff->{'certs'} || '') ],
	 'cacerts' => [ grep { $_ ne '' } split(/\s*,\s*/, $eff->{'cacerts'} || '') ],
	 'raw' => $sect };
}

# swanctl_to_canonical(&tree, &conn)
sub swanctl_to_canonical
{
my ($tree, $conn) = @_;
my ($eff, $inh) = &swanctl_effective($tree, $conn);

my $t = { 'name' => $conn->{'name'},
	  'backend' => 'swanctl',
	  'raw' => $conn,
	  'file' => $conn->{'file'},
	  'inherited' => $inh,
	  'unknown' => { },
	  'refs' => $conn->{'refs'} };

foreach my $k (keys %$eff) {
	$t->{'unknown'}->{$k} = $eff->{$k}
		if (!grep { $_ eq $k } @swanctl_known_conn);
	}

my $ra = $eff->{'remote_addrs'};
# swanctl defaults remote_addrs to %any when absent, which is precisely the road-warrior
# shape -- unlike ipsec.conf, where right= must be given explicitly.
$t->{'kind'} = (!defined($ra) || $ra eq '' || $ra =~ /^%any$/i ||
		($eff->{'pools'} || '') ne '') ? 'roadwarrior' : 'site';

my $v = $eff->{'version'};
$t->{'version'} = !defined($v) || $v eq '' || $v eq '0' ? 0 : $v;

foreach my $pair ([ 'local', 'local' ], [ 'remote', 'remote' ]) {
	my ($ck, $side) = @$pair;
	my @rounds = map { &swanctl_auth_round($tree, $_) }
			 &swanctl_auth_sections($conn, $side);
	$t->{$ck} = { 'addrs' => $eff->{$side.'_addrs'},
		      'sourceip' => undef,
		      'auths' => \@rounds };
	}
$t->{'local'}->{'sourceip'} = $eff->{'vips'};

my @children;
my $ch = &swanctl_subsection($conn, 'children');
foreach my $c (grep { $_->{'section'} } @{$ch->{'members'} || []}) {
	my ($ce) = &swanctl_effective($tree, $c);
	my ($esp, $strict) = &swanctl_split_props($ce->{'esp_proposals'});
	my %unk;
	foreach my $k (keys %$ce) {
		$unk{$k} = $ce->{$k} if (!grep { $_ eq $k } @swanctl_known_child);
		}
	push(@children, {
		'name' => $c->{'name'},
		'local_ts'  => [ grep { $_ ne '' } split(/\s*,\s*/, $ce->{'local_ts'} || '') ],
		'remote_ts' => [ grep { $_ ne '' } split(/\s*,\s*/, $ce->{'remote_ts'} || '') ],
		'mode' => lc($ce->{'mode'} || 'tunnel'),
		'esp_proposals' => $esp,
		'strict' => $strict,
		'start_action' => lc($ce->{'start_action'} || 'none'),
		'dpd_action' => lc($ce->{'dpd_action'} || ''),
		'rekey_time' => $ce->{'rekey_time'},
		'life_time' => $ce->{'life_time'},
		'unknown' => \%unk,
		'raw' => $c });
	}
$t->{'children'} = \@children;

my ($ike, $ike_strict) = &swanctl_split_props($eff->{'proposals'});
$t->{'proposals'} = $ike;
$t->{'ike_strict'} = $ike_strict;

# Lifetimes are already in swanctl semantics here -- rekey_time is the soft rekey point,
# life_time the hard limit. No conversion, and deliberately no normalising of "4h" to
# 14400: that would produce a spurious diff on every save.
$t->{'rekey_time'} = $eff->{'rekey_time'};
$t->{'life_time'} = $eff->{'over_time'};
$t->{'rand_time'} = $eff->{'rand_time'};
$t->{'child_rekey_time'} = $children[0] ? $children[0]->{'rekey_time'} : undef;
$t->{'child_life_time'} = $children[0] ? $children[0]->{'life_time'} : undef;

$t->{'dpd_delay'} = $eff->{'dpd_delay'};
$t->{'dpd_timeout'} = $eff->{'dpd_timeout'};
$t->{'mobike'} = &swanctl_bool($eff->{'mobike'});
$t->{'encap'} = &swanctl_bool($eff->{'encap'});
$t->{'pools'} = [ grep { $_ ne '' } split(/\s*,\s*/, $eff->{'pools'} || '') ];
$t->{'vips'} = [ grep { $_ ne '' } split(/\s*,\s*/, $eff->{'vips'} || '') ];

return $t;
}

# swanctl_split_props(str)
# swanctl proposals are strict by default; appending 'default' makes them permissive.
# stroke inverts this with a trailing '!' meaning strict. The canonical model carries a
# 'strict' boolean and each writer emits its own idiom.
sub swanctl_split_props
{
my ($s) = @_;
return ([ ], 1) if (!defined($s) || $s eq '');
my @p = grep { $_ ne '' } split(/\s*,\s*/, $s);
my $strict = 1;
@p = grep { my $keep = lc($_) ne 'default'; $strict = 0 if (!$keep); $keep } @p;
return (\@p, $strict);
}

sub swanctl_bool
{
my ($v) = @_;
return undef if (!defined($v) || $v eq '');
return $v =~ /^(yes|1|true)$/i ? 1 : 0;
}

# list_swanctl_tunnels()
sub list_swanctl_tunnels
{
my $tree = &get_swanctl_config();
return map { &swanctl_to_canonical($tree, $_) } &swanctl_conns($tree);
}

# ---------------------------------------------------------------------------
# Write path
#
# Same rule as the stroke backend: splice only the settings the UI owns, diff
# SEMANTICALLY so a field whose meaning is unchanged is never touched, and never
# regenerate a file.
# ---------------------------------------------------------------------------

# canonical_to_swanctl(&tunnel)
# Returns [ [ \@relpath, value ], ... ] describing the settings this tunnel owns,
# relative to its connections.<conn> section. An undef value means "remove".
sub canonical_to_swanctl
{
my ($t) = @_;
my @rv;
push(@rv, [ [ 'version' ], $t->{'version'} ? $t->{'version'} : undef ]);
push(@rv, [ [ 'local_addrs' ], &sw_addrs($t->{'local'}->{'addrs'}) ]);
push(@rv, [ [ 'remote_addrs' ], &sw_addrs($t->{'remote'}->{'addrs'}) ]);
push(@rv, [ [ 'proposals' ], @{$t->{'proposals'}||[]}
	      ? join(",", @{$t->{'proposals'}}).($t->{'ike_strict'} ? "" : ",default")
	      : undef ]);
push(@rv, [ [ 'rekey_time' ], $t->{'rekey_time'} ]);
push(@rv, [ [ 'over_time' ], $t->{'life_time'} ]);
push(@rv, [ [ 'rand_time' ], $t->{'rand_time'} ]);
push(@rv, [ [ 'dpd_delay' ], $t->{'dpd_delay'} ]);
push(@rv, [ [ 'dpd_timeout' ], $t->{'dpd_timeout'} ]);
push(@rv, [ [ 'mobike' ], defined($t->{'mobike'}) ? ($t->{'mobike'}?'yes':'no') : undef ]);
push(@rv, [ [ 'encap' ], defined($t->{'encap'}) ? ($t->{'encap'}?'yes':'no') : undef ]);
push(@rv, [ [ 'pools' ], @{$t->{'pools'}||[]} ? join(",", @{$t->{'pools'}}) : undef ]);
push(@rv, [ [ 'vips' ], @{$t->{'vips'}||[]} ? join(",", @{$t->{'vips'}}) : undef ]);

# Auth rounds. A single round is spelled 'local'; multiple become local-1, local-2, ...
foreach my $side ('local', 'remote') {
	my @a = @{$t->{$side}->{'auths'} || []};
	for (my $i = 0; $i < @a; $i++) {
		my $sect = @a == 1 ? $side : $side."-".($i+1);
		my $r = $a[$i];
		push(@rv, [ [ $sect, 'auth' ], $r->{'auth'} ]);
		push(@rv, [ [ $sect, 'id' ], $r->{'id'} ]);
		push(@rv, [ [ $sect, 'eap_id' ], $r->{'eap_id'} ]);
		push(@rv, [ [ $sect, 'certs' ], @{$r->{'certs'}||[]}
			      ? join(",", @{$r->{'certs'}}) : undef ]);
		push(@rv, [ [ $sect, 'cacerts' ], @{$r->{'cacerts'}||[]}
			      ? join(",", @{$r->{'cacerts'}}) : undef ]);
		}
	}

foreach my $c (@{$t->{'children'} || []}) {
	my $n = $c->{'name'} || $t->{'name'};
	push(@rv, [ [ 'children', $n, 'local_ts' ], @{$c->{'local_ts'}||[]}
		      ? join(",", @{$c->{'local_ts'}}) : undef ]);
	push(@rv, [ [ 'children', $n, 'remote_ts' ], @{$c->{'remote_ts'}||[]}
		      ? join(",", @{$c->{'remote_ts'}}) : undef ]);
	push(@rv, [ [ 'children', $n, 'mode' ],
		    $c->{'mode'} && $c->{'mode'} ne 'tunnel' ? $c->{'mode'} : undef ]);
	push(@rv, [ [ 'children', $n, 'esp_proposals' ], @{$c->{'esp_proposals'}||[]}
		      ? join(",", @{$c->{'esp_proposals'}}).($c->{'strict'} ? "" : ",default")
		      : undef ]);
	push(@rv, [ [ 'children', $n, 'start_action' ],
		    $c->{'start_action'} && $c->{'start_action'} ne 'none'
		      ? $c->{'start_action'} : undef ]);
	push(@rv, [ [ 'children', $n, 'dpd_action' ], $c->{'dpd_action'} ]);
	push(@rv, [ [ 'children', $n, 'rekey_time' ], $c->{'rekey_time'} ]);
	push(@rv, [ [ 'children', $n, 'life_time' ], $c->{'life_time'} ]);
	}
return \@rv;
}

# swanctl_walk(&conn, &relpath)
# Finds the node at a path relative to a connection section, or undef.
sub swanctl_walk
{
my ($conn, $path) = @_;
my $cur = $conn;
foreach my $p (@$path) {
	my $next;
	foreach my $m (@{$cur->{'members'} || []}) {
		if (defined($m->{'name'}) && $m->{'name'} eq $p) { $next = $m; last; }
		}
	return undef if (!$next);
	$cur = $next;
	}
return $cur;
}

# save_swanctl_tunnel(&tunnel)
# sw_any_change(&pairs, &oldv)
# True if the desired settings (canonical_to_swanctl output) differ in any way from what
# is on disk (%oldv keyed by \0-joined path). Used to decide whether to expand inline
# sections -- we only reformat when there is a real change to write.
sub sw_any_change
{
my ($new, $oldv) = @_;
foreach my $e (@$new) {
	my ($path, $nv) = @$e;
	my $k = join("\0", @$path);
	my $ov = $oldv->{$k};
	# Normalise BOTH sides empty->undef. swanctl_to_canonical coerces some unset fields
	# (dpd_action) to '', so %oldv can hold '' where the desired state holds undef; the
	# two mean the same thing (not set), and treating them as different would trigger a
	# needless inline-expansion reformat on a no-op save.
	$nv = undef if (defined($nv) && $nv eq '');
	$ov = undef if (defined($ov) && $ov eq '');
	next if (!defined($nv) && !defined($ov));
	return 1 if (!defined($nv) || !defined($ov) || $nv ne $ov);
	}
return 0;
}

sub save_swanctl_tunnel
{
my ($t) = @_;
my $conn = $t->{'raw'} || &error("save_swanctl_tunnel: no raw section");
my $tree = &get_swanctl_config();
my $fresh = &swanctl_find_conn($tree, $conn->{'name'}) || $conn;

# Semantic diff, exactly as on the stroke side: render the CURRENT file through the
# same canonical->settings function as the desired state and compare. A setting whose
# meaning is unchanged is never touched, whatever spelled it.
my $cur = &swanctl_to_canonical($tree, $fresh);
my $new = &canonical_to_swanctl($t);
my $old = &canonical_to_swanctl($cur);
my %oldv = map { join("\0", @{$_->[0]}) => $_->[1] } @$old;

# If a real change is pending AND this connection has any inline-brace section, expand
# those to multi-line first -- otherwise editing or adding a member of an inline section
# would splice through its braces. Done only when something actually changes, so a no-op
# save still leaves the file byte-identical.
# Removing a traffic selector pair counts as a change for this purpose even though no
# setting differs: the pair's whole section is about to be spliced out, and doing that to
# an inline `children { a {...} b {...} }` would splice through its braces.
if ((&sw_any_change($new, \%oldv) || &sw_orphan_children($fresh, $t)) &&
    &sw_deinline($fresh)) {
	$tree = &get_swanctl_config();
	$fresh = &swanctl_find_conn($tree, $conn->{'name'}) || $conn;
	$cur = &swanctl_to_canonical($tree, $fresh);
	$old = &canonical_to_swanctl($cur);
	%oldv = map { join("\0", @{$_->[0]}) => $_->[1] } @$old;
	}

my ($eff) = &swanctl_effective($tree, $fresh);
my $changed = 0;

# Children the file still has but the model no longer does -- the user removed a traffic
# selector pair. This has to happen explicitly: canonical_to_swanctl only emits settings
# for children that still EXIST, so the loop below never visits a removed one and its
# section would survive untouched. Deleting a pair looked like it worked and silently did
# nothing at all until this was added.
#
# Before the settings loop, so the tree the loop walks is already renumbered.
foreach my $m (&sw_orphan_children($fresh, $t)) {
	my $kids = $m->{'parent'};
	&delete_node($m, $tree);
	$kids->{'members'} = [ grep { $_ ne $m } @{$kids->{'members'} || []} ];
	$changed++;
	}

foreach my $e (@$new) {
	my ($path, $nv) = @$e;
	my $key = join("\0", @$path);
	my $ov = $oldv{$key};
	$nv = undef if (defined($nv) && $nv eq '');
	next if (!defined($nv) && !defined($ov));
	next if (defined($nv) && defined($ov) && $nv eq $ov);

	my $node = &swanctl_walk($fresh, $path);
	if (!defined($nv)) {
		# Only remove what this connection actually owns. If the value came from a
		# ':' reference there is nothing here to delete.
		if ($node && !$node->{'section'}) {
			&delete_node($node, $tree);
			$changed++;
			}
		next;
		}
	if ($node && !$node->{'section'}) {
		$node->{'value'} = $nv;
		&save_node($node);
		$changed++;
		next;
		}
	# Missing: create it, making any intermediate sections first.
	my $parent = $fresh;
	my @p = @$path;
	my $leaf = pop(@p);
	foreach my $p (@p) {
		my $n = &swanctl_walk($parent, [ $p ]);
		if (!$n) {
			$n = { 'name' => $p, 'value' => '', 'section' => 1,
			       'members' => [ ], 'parent' => $parent,
			       'file' => $parent->{'file'},
			       'indent' => &sw_child_indent($parent),
			       'path' => [ @{$parent->{'path'}}, $p ] };
			&create_node($parent, $n, $tree);
			push(@{$parent->{'members'}}, $n);
			}
		$parent = $n;
		}
	my $n = { 'name' => $leaf, 'value' => $nv, 'section' => 0,
		  'parent' => $parent, 'file' => $parent->{'file'},
		  'indent' => &sw_child_indent($parent),
		  'path' => [ @{$parent->{'path'}}, $leaf ] };
	&create_node($parent, $n, $tree);
	push(@{$parent->{'members'}}, $n);
	$changed++;
	}
return $changed ? 1 : 0;
}

# sw_addrs(addr)
# An endpoint address as swanctl spells it.
#
# %defaultroute is ipsec.conf syntax and swanctl.conf(5) does not list it: local_addrs takes
# addresses, DNS names, subnets or ranges, and defaults to %any. Given %defaultroute charon
# tries to RESOLVE it, logs "Name or service not known", then cannot determine a source
# address and assumes it is behind NAT -- which is not cosmetic, since it can then apply UDP
# encapsulation that does not belong.
#
# Same value, different spelling per backend, exactly like a pre-shared key being spelled
# 'ike' on disk (see %swanctl_sec_types). Translating on write also repairs connections
# already carrying the bad value: they come right the next time they are saved.
sub sw_addrs
{
my ($a) = @_;
return defined($a) && $a =~ /^%defaultroute$/i ? '%any' : $a;
}

# sw_orphan_children(&conn, &tunnel)
# The children.<name> sections present in the file that the tunnel no longer carries.
#
# Names are how a child is identified on disk, and save_tunnel.cgi derives an unnamed
# child's name from the tunnel exactly as canonical_to_swanctl does, so the same fallback
# is used here -- otherwise renaming nothing would look like "delete every child and add
# them all back".
sub sw_orphan_children
{
my ($conn, $t) = @_;
my $kids = &swanctl_subsection($conn, 'children') || return ( );
my %keep = map { ($_->{'name'} || $t->{'name'}) => 1 } @{$t->{'children'} || []};
return grep { $_->{'section'} && defined($_->{'name'}) && !$keep{$_->{'name'}} }
	    @{$kids->{'members'} || []};
}

# create_swanctl_tunnel(&tunnel)
# New connections land in the module's add-file (conf.d/remotswan.conf by default) rather
# than swanctl.conf. The shipped swanctl.conf is 569 lines of which one is live --
# `include conf.d/*.conf` -- so conf.d is where the packaging intends config to go.
sub create_swanctl_tunnel
{
my ($t) = @_;
my $file = &swanctl_addfile();
my $dir = $file; $dir =~ s{/[^/]*$}{};
-d $dir || &make_dir($dir, 0750);
if (!-e $file) {
	&open_lock_tempfile(my $fh, ">$file");
	&print_tempfile($fh, "# Created by remotSwan\nconnections {\n}\n");
	&close_tempfile($fh);
	&set_ownership_permissions(0, 0, 0640, $file);
	}
my $tree = &parse_swanctl($file);
my ($conns) = &swanctl_sections($tree, 'connections');
if (!$conns) {
	my $lref = &read_file_lines($file);
	push(@$lref, "connections {", "}");
	&flush_file_lines($file);
	$tree = &parse_swanctl($file);
	($conns) = &swanctl_sections($tree, 'connections');
	}
# Render the whole connection block and splice it in ONCE.
#
# The obvious alternative -- create the section, then let save_swanctl_tunnel() add each
# setting via create_node() -- means dozens of interleaved splices and renumbers on a tree
# that is being mutated as it is walked. That is exactly how the first version silently
# produced a corrupt file. Emitting the finished text in a single splice has no
# intermediate states to get wrong.
my $lref = &read_file_lines($file);
splice(@$lref, $conns->{'eline'}, 0, &swanctl_render_conn($t, "\t"));
&flush_file_lines($file);
return 1;
}

# swanctl_render_conn(&tunnel, indent)
# The connection block as lines, nested from canonical_to_swanctl's paths.
sub swanctl_render_conn
{
my ($t, $ind) = @_;
my $pairs = &canonical_to_swanctl($t);

# Build a real NESTED tree from the flat paths, so repeated parents share one section.
#
# The first version emitted a section chain per leaf group, which is fine while every
# parent appears once. Give it four children -- children.p1.*, children.p2.* ... -- and
# it wrote four separate `children { }` blocks inside one connection, and only the last
# survived a re-parse. That went unnoticed because until the traffic-selector repeater
# existed, nothing could create a tunnel with more than one child.
my $root = { 'v' => [ ], 's' => { }, 'o' => [ ] };
foreach my $e (@$pairs) {
	my ($path, $val) = @$e;
	next if (!defined($val) || $val eq '');
	my @p = @$path;
	my $leaf = pop(@p);
	my $node = $root;
	foreach my $seg (@p) {
		if (!$node->{'s'}->{$seg}) {
			$node->{'s'}->{$seg} = { 'v' => [ ], 's' => { }, 'o' => [ ] };
			push(@{$node->{'o'}}, $seg);      # first-seen order
			}
		$node = $node->{'s'}->{$seg};
		}
	push(@{$node->{'v'}}, [ $leaf, $val ]);
	}

my @out = ($ind.$t->{'name'}." {");
push(@out, &swanctl_render_node($root, $ind."\t"));
push(@out, $ind."}");
return @out;
}

# swanctl_render_node(&node, indent)
# Settings first, then subsections in first-seen order -- charon does not care, a reader
# does, and stable output keeps diffs honest.
sub swanctl_render_node
{
my ($node, $ind) = @_;
my @out;
foreach my $v (@{$node->{'v'}}) {
	push(@out, $ind.$v->[0]." = ".$v->[1]);
	}
foreach my $k (@{$node->{'o'}}) {
	push(@out, $ind.$k." {");
	push(@out, &swanctl_render_node($node->{'s'}->{$k}, $ind."\t"));
	push(@out, $ind."}");
	}
return @out;
}

# delete_swanctl_tunnel(&tunnel)
sub delete_swanctl_tunnel
{
my ($t) = @_;
my $conn = $t->{'raw'} || &error("delete_swanctl_tunnel: no raw section");
my $tree = &get_swanctl_config();
my $fresh = &swanctl_find_conn($tree, $conn->{'name'}) || $conn;
&delete_node($fresh, $tree);
return 1;
}

# ---------------------------------------------------------------------------
# Secrets
#
# Note the naming trap: swanctl spells a pre-shared key as a section named ike<suffix>,
# NOT psk<suffix> (swanctl.conf(5): "secrets.ike<suffix>"). The canonical type is 'psk'
# because that is what it is and what stroke calls it; 'ike' is only the on-disk spelling.
# ---------------------------------------------------------------------------

# canonical type <-> swanctl section prefix
%swanctl_sec_types = ( 'psk' => 'ike', 'eap' => 'eap', 'xauth' => 'xauth',
		       'ntlm' => 'ntlm', 'ppk' => 'ppk', 'private' => 'private',
		       'rsa' => 'rsa', 'ecdsa' => 'ecdsa', 'pkcs8' => 'pkcs8',
		       'pkcs12' => 'pkcs12', 'token' => 'token' );

# list_swanctl_secrets()
# Canonical secrets:
#   { 'type' => 'psk'|'eap'|..., 'ids' => [..], 'secret' => '..', 'file' => '..',
#     'name' => 'ike-net-net', 'raw' => <node>, 'confile' => '..' }
sub list_swanctl_secrets
{
my $tree = &get_swanctl_config();
my %rev = reverse %swanctl_sec_types;
my @rv;
foreach my $sec (&swanctl_sections($tree, 'secrets')) {
	foreach my $n (grep { $_->{'section'} } @{$sec->{'members'} || []}) {
		# Section is <prefix> or <prefix>-<suffix>; suffix is arbitrary.
		my ($prefix) = $n->{'name'} =~ /^([^-]+)/;
		my $type = $rev{$prefix};
		next if (!$type);
		my ($eff) = &swanctl_effective($tree, $n);
		# id, id-1, id-2, ... in numeric order
		my @ids;
		foreach my $k (sort { my ($x) = $a =~ /-(\d+)$/; my ($y) = $b =~ /-(\d+)$/;
				      ($x||0) <=> ($y||0) }
			       grep { /^id(-\d+)?$/ } keys %$eff) {
			push(@ids, $eff->{$k}) if ($eff->{$k} ne '');
			}
		push(@rv, { 'type' => $type,
			    'ids' => \@ids,
			    'secret' => $eff->{'secret'},
			    'file' => $eff->{'file'},
			    'name' => $n->{'name'},
			    'raw' => $n,
			    'confile' => $n->{'file'},
			    'idx' => scalar(@rv) });
		}
	}
return @rv;
}

# save_swanctl_secret(&secret)
sub save_swanctl_secret
{
my ($s) = @_;
my $n = $s->{'raw'} || &error("save_swanctl_secret: no raw section");
my $tree = &get_swanctl_config();
# Re-find by name so line numbers are current.
my $fresh;
foreach my $sec (&swanctl_sections($tree, 'secrets')) {
	($fresh) = grep { $_->{'name'} eq $n->{'name'} } @{$sec->{'members'} || []};
	last if ($fresh);
	}
$fresh ||= $n;

# Expand an inline-brace secret section ("ike-1 { secret = x }") before editing its
# members. sw_deinline is a no-op when nothing is inline, which is the usual case.
if (&sw_deinline($fresh)) {
	$tree = &get_swanctl_config();
	foreach my $sec (&swanctl_sections($tree, 'secrets')) {
		my ($f) = grep { $_->{'name'} eq $n->{'name'} } @{$sec->{'members'} || []};
		$fresh = $f, last if ($f);
		}
	}

my @want = ( [ 'secret', $s->{'secret'} ], [ 'file', $s->{'file'} ] );
my @ids = @{$s->{'ids'} || []};
if (@ids == 1) {
	push(@want, [ 'id', $ids[0] ]);
	}
else {
	for (my $i = 0; $i < @ids; $i++) { push(@want, [ 'id-'.($i+1), $ids[$i] ]); }
	}
# Remove any id keys we are no longer using, so shrinking the list does not leave
# orphans behind.
my %keep = map { $_->[0] => 1 } @want;
foreach my $m (@{$fresh->{'members'} || []}) {
	next if ($m->{'section'} || !defined($m->{'name'}));
	next if ($m->{'name'} !~ /^id(-\d+)?$/ || $keep{$m->{'name'}});
	push(@want, [ $m->{'name'}, undef ]);
	}

my $changed = 0;
foreach my $w (@want) {
	my ($k, $v) = @$w;
	$v = undef if (defined($v) && $v eq '');
	my $node = &swanctl_walk($fresh, [ $k ]);
	if (!defined($v)) {
		if ($node && !$node->{'section'}) { &delete_node($node, $tree); $changed++; }
		next;
		}
	if ($node && !$node->{'section'}) {
		next if ($node->{'value'} eq $v);
		$node->{'value'} = $v;
		&save_node($node);
		$changed++;
		next;
		}
	my $new = { 'name' => $k, 'value' => $v, 'section' => 0, 'parent' => $fresh,
		    'file' => $fresh->{'file'}, 'indent' => &sw_child_indent($fresh),
		    'path' => [ @{$fresh->{'path'}}, $k ] };
	&create_node($fresh, $new, $tree);
	push(@{$fresh->{'members'}}, $new);
	$changed++;
	}
&secure_secrets_file($fresh->{'file'});
return $changed ? 1 : 0;
}

# create_swanctl_secret(&secret)
sub create_swanctl_secret
{
my ($s) = @_;
my $file = &swanctl_addfile();
my $dir = $file; $dir =~ s{/[^/]*$}{};
-d $dir || &make_dir($dir, 0750);
if (!-e $file) {
	&open_lock_tempfile(my $fh, ">$file");
	&print_tempfile($fh, "# Created by remotSwan\n");
	&close_tempfile($fh);
	}
my $tree = &parse_swanctl($file);
my ($sec) = &swanctl_sections($tree, 'secrets');
if (!$sec) {
	my $lref = &read_file_lines($file);
	push(@$lref, "secrets {", "}");
	&flush_file_lines($file);
	$tree = &parse_swanctl($file);
	($sec) = &swanctl_sections($tree, 'secrets');
	}
my $prefix = $swanctl_sec_types{$s->{'type'}} || &error("unknown secret type");
my $name = $s->{'name'} || $prefix."-".&swanctl_secret_suffix($prefix);

# Render and splice once -- same reason as create_swanctl_tunnel.
my @lines = ("\t".$name." {");
push(@lines, "\t\tsecret = ".$s->{'secret'}) if ($s->{'secret'} ne '');
push(@lines, "\t\tfile = ".$s->{'file'}) if ($s->{'file'} ne '');
my @ids = @{$s->{'ids'} || []};
if (@ids == 1) {
	push(@lines, "\t\tid = ".$ids[0]);
	}
else {
	for (my $i = 0; $i < @ids; $i++) { push(@lines, "\t\tid-".($i+1)." = ".$ids[$i]); }
	}
push(@lines, "\t}");
my $lref = &read_file_lines($file);
splice(@$lref, $sec->{'eline'}, 0, @lines);
&flush_file_lines($file);
&secure_secrets_file($file);
return 1;
}

# swanctl_secret_suffix(prefix)
# A free section name, since suffixes are arbitrary but must be unique.
sub swanctl_secret_suffix
{
my ($prefix) = @_;
my %used = map { $_->{'name'} => 1 } &list_swanctl_secrets();
for (my $i = 1; ; $i++) {
	return $i if (!$used{$prefix."-".$i});
	}
}

# delete_swanctl_secret(&secret)
sub delete_swanctl_secret
{
my ($s) = @_;
my $tree = &get_swanctl_config();
my $fresh;
foreach my $sec (&swanctl_sections($tree, 'secrets')) {
	($fresh) = grep { $_->{'name'} eq $s->{'name'} } @{$sec->{'members'} || []};
	last if ($fresh);
	}
$fresh || &error($text{'sec_egone'});
&delete_node($fresh, $tree);
return 1;
}

# ---------------------------------------------------------------------------
# Address pools
#
# A pool is a range of addresses handed to road-warrior clients. This is a swanctl-only
# object: ipsec.conf has no pools section at all. Its rightsourceip= takes a subnet or
# range INLINE on the conn, or %poolname referring to a pool defined somewhere else
# entirely (the attr-sql plugin, via the `ipsec pool` command) -- there is no way to
# define one in the file. So the stroke backend has no pools to manage, and the UI says
# so rather than pretending.
# ---------------------------------------------------------------------------

# Attribute types swanctl.conf(5) names for pools.<name>.<attr>. Anything else is legal
# too -- "<attr> can be a numerical identifier" -- so unknown attributes are preserved
# rather than dropped.
@pool_attr_types = qw(dns nbns dhcp netmask server subnet split_include split_exclude);

# list_swanctl_pools()
#   { 'name' => 'rw_pool', 'addrs' => '10.9.0.0/24',
#     'attrs' => { 'dns' => '8.8.8.8, 8.8.4.4' },
#     'raw' => <node>, 'file' => '..', 'idx' => n }
sub list_swanctl_pools
{
my $tree = &get_swanctl_config();
my @rv;
foreach my $sec (&swanctl_sections($tree, 'pools')) {
	foreach my $n (grep { $_->{'section'} } @{$sec->{'members'} || []}) {
		my ($eff, $inh) = &swanctl_effective($tree, $n);
		my %attrs;
		foreach my $k (keys %$eff) {
			next if ($k eq 'addrs');
			$attrs{$k} = $eff->{$k};
			}
		push(@rv, { 'name' => $n->{'name'},
			    'addrs' => $eff->{'addrs'},
			    'attrs' => \%attrs,
			    'inherited' => $inh,
			    'raw' => $n,
			    'file' => $n->{'file'},
			    'idx' => scalar(@rv) });
		}
	}
return @rv;
}

# get_swanctl_pool(name)
sub get_swanctl_pool
{
my ($name) = @_;
my ($p) = grep { $_->{'name'} eq $name } &list_swanctl_pools();
return $p;
}

# save_swanctl_pool(&pool)
sub save_swanctl_pool
{
my ($p) = @_;
my $n = $p->{'raw'} || &error("save_swanctl_pool: no raw section");
my $tree = &get_swanctl_config();
my $fresh;
foreach my $sec (&swanctl_sections($tree, 'pools')) {
	($fresh) = grep { $_->{'name'} eq $n->{'name'} } @{$sec->{'members'} || []};
	last if ($fresh);
	}
$fresh || &error($text{'pool_egone'});

# Expand an inline-brace pool section before editing its members (no-op when not inline).
if (&sw_deinline($fresh)) {
	$tree = &get_swanctl_config();
	foreach my $sec (&swanctl_sections($tree, 'pools')) {
		my ($f) = grep { $_->{'name'} eq $n->{'name'} } @{$sec->{'members'} || []};
		$fresh = $f, last if ($f);
		}
	}

my @want = ( [ 'addrs', $p->{'addrs'} ] );
foreach my $k (sort keys %{$p->{'attrs'} || {}}) {
	push(@want, [ $k, $p->{'attrs'}->{$k} ]);
	}
# Remove attributes the pool no longer has, so clearing a field really clears it.
# Only keys present in %attrs are considered: an attribute the caller never modelled
# (a numeric one, say) is not in @want and so is never removed.
my %keep = map { $_->[0] => 1 } @want;
foreach my $m (@{$fresh->{'members'} || []}) {
	next if ($m->{'section'} || !defined($m->{'name'}));
	push(@want, [ $m->{'name'}, undef ]) if (!$keep{$m->{'name'}});
	}

my $changed = 0;
foreach my $w (@want) {
	my ($k, $v) = @$w;
	$v = undef if (defined($v) && $v eq '');
	my $node = &swanctl_walk($fresh, [ $k ]);
	if (!defined($v)) {
		if ($node && !$node->{'section'}) { &delete_node($node, $tree); $changed++; }
		next;
		}
	if ($node && !$node->{'section'}) {
		next if ($node->{'value'} eq $v);
		$node->{'value'} = $v;
		&save_node($node);
		$changed++;
		next;
		}
	my $new = { 'name' => $k, 'value' => $v, 'section' => 0, 'parent' => $fresh,
		    'file' => $fresh->{'file'}, 'indent' => &sw_child_indent($fresh),
		    'path' => [ @{$fresh->{'path'}}, $k ] };
	&create_node($fresh, $new, $tree);
	push(@{$fresh->{'members'}}, $new);
	$changed++;
	}
return $changed ? 1 : 0;
}

# create_swanctl_pool(&pool)
sub create_swanctl_pool
{
my ($p) = @_;
my $file = &swanctl_addfile();
my $dir = $file; $dir =~ s{/[^/]*$}{};
-d $dir || &make_dir($dir, 0750);
if (!-e $file) {
	&open_lock_tempfile(my $fh, ">$file");
	&print_tempfile($fh, "# Created by remotSwan\n");
	&close_tempfile($fh);
	}
my $tree = &parse_swanctl($file);
my ($sec) = &swanctl_sections($tree, 'pools');
if (!$sec) {
	my $lref = &read_file_lines($file);
	push(@$lref, "pools {", "}");
	&flush_file_lines($file);
	$tree = &parse_swanctl($file);
	($sec) = &swanctl_sections($tree, 'pools');
	}
# Rendered and spliced once, for the same reason create_swanctl_tunnel is.
my @lines = ("\t".$p->{'name'}." {", "\t\taddrs = ".$p->{'addrs'});
foreach my $k (sort keys %{$p->{'attrs'} || {}}) {
	next if ($p->{'attrs'}->{$k} eq '');
	push(@lines, "\t\t".$k." = ".$p->{'attrs'}->{$k});
	}
push(@lines, "\t}");
my $lref = &read_file_lines($file);
splice(@$lref, $sec->{'eline'}, 0, @lines);
&flush_file_lines($file);
return 1;
}

# delete_swanctl_pool(&pool)
sub delete_swanctl_pool
{
my ($p) = @_;
my $tree = &get_swanctl_config();
my $fresh;
foreach my $sec (&swanctl_sections($tree, 'pools')) {
	($fresh) = grep { $_->{'name'} eq $p->{'name'} } @{$sec->{'members'} || []};
	last if ($fresh);
	}
$fresh || &error($text{'pool_egone'});
&delete_node($fresh, $tree);
return 1;
}

# swanctl_pool_users(name)
# Connections referencing this pool. Deleting a pool out from under a connection leaves
# its clients with no address and charon gives no useful diagnostic, so the UI refuses
# rather than letting it happen quietly.
sub swanctl_pool_users
{
my ($name) = @_;
my @rv;
foreach my $t (&list_swanctl_tunnels()) {
	push(@rv, $t->{'name'}) if (grep { $_ eq $name } @{$t->{'pools'} || []});
	}
return @rv;
}

# ---------------------------------------------------------------------------
# Status / control
# ---------------------------------------------------------------------------

# swanctl_is_running()
# The unit being active is not enough: charon can be up with a wedged vici socket, in
# which case every swanctl call fails and the UI would show a live daemon with no SAs.
sub swanctl_is_running
{
my $u = &find_unit_by_kind('swanctl');
return 0 if (!$u || $u->{'active'} ne 'active');
&backquote_command("$config{'swanctl_cmd'} --stats >/dev/null 2>&1");
return $? ? 0 : 1;
}

# swanctl_list_sas()
sub swanctl_list_sas
{
my $out = &backquote_command("$config{'swanctl_cmd'} --list-sas 2>&1");
return ( ) if ($?);
my @rv;
my $conn;
my $lastchild;
my $lastike;
foreach my $l (split(/\r?\n/, $out)) {
	# net-net: #1, ESTABLISHED, IKEv2, abc123_i def456_r
	if ($l =~ /^(\S+):\s+#(\d+),\s+(\S+?),?\s+(.*)$/) {
		$conn = $1;
		$lastchild = undef;
		$lastike = { 'conn' => $1, 'uniqueid' => $2, 'state' => uc($3),
			     'info' => $4, 'child' => 0 };
		push(@rv, $lastike);
		}
	#   net-net: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256
	elsif ($l =~ /^\s+(\S+):\s+#(\d+),\s+reqid\s+\d+,\s+(\S+?),?\s+(.*)$/) {
		$lastchild = { 'conn' => $1, 'uniqueid' => $2, 'state' => uc($3),
			       'info' => $4, 'child' => 1, 'ike' => $conn,
			       'bytes_in' => 0, 'bytes_out' => 0,
			       'packets_in' => 0, 'packets_out' => 0 };
		push(@rv, $lastchild);
		}
	# The counter lines belong to the child SA just above them:
	#     in  c4723b2e,      1234 bytes,     10 packets
	#     out c7b35a02,       567 bytes,      8 packets
	elsif ($lastchild && $l =~ /^\s+(in|out)\s+\S+,\s+(\d+)\s+bytes,\s+(\d+)\s+packets/) {
		$lastchild->{'bytes_'.$1} = $2;
		$lastchild->{'packets_'.$1} = $3;
		}
	# How long it has been up, on its own line under the SA it belongs to:
	#     established 12s ago, rekeying in 13503s          (the IKE SA)
	#       installed 12s ago, rekeying in 3357s           (a child SA)
	# The two words are what tells them apart, so neither can be attributed to the
	# wrong SA however they are indented.
	elsif ($lastike && $l =~ /^\s+established\s+(.*?)\s+ago\b/) {
		$lastike->{'age'} = &parse_ago($1);
		}
	elsif ($lastchild && $l =~ /^\s+installed\s+(.*?)\s+ago\b/) {
		$lastchild->{'age'} = &parse_ago($1);
		}
	}
return @rv;
}

# swanctl_tunnel_status(name, &sas)
sub swanctl_tunnel_status
{
my ($name, $sas) = @_;
foreach my $s (@$sas) {
	next if ($s->{'conn'} ne $name);
	return 'up' if ($s->{'state'} =~ /ESTABLISHED|INSTALLED/);
	return 'connecting';
	}
return 'down';
}

# swanctl_apply_config()
# --load-all reloads connections, secrets, pools and authorities without dropping
# established SAs. Never a restart.
sub swanctl_apply_config
{
my $out = &backquote_logged("$config{'swanctl_cmd'} --load-all --noprompt 2>&1");
return $? ? "<pre>".&html_escape($out)."</pre>" : undef;
}

1;
