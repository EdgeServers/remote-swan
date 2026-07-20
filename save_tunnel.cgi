#!/usr/bin/perl
# save_tunnel.cgi
# Validates and saves one tunnel, or deletes it.
#
# Lifecycle follows the standard Webmin shape (as in ipsec/save.cgi):
#   ReadParse -> error_setup -> validate -> lock_file -> mutate -> unlock_file
#            -> webmin_log -> redirect

require './remotswan-lib.pl';
require './tunnel-form.pl';
&ReadParse();
&error_setup($text{'save_err'});

$access{'tunnels'} == 2 || &error($text{'edit_ecannot'});

my $backend = &detect_backend() || &error($text{'edit_ebackend'});

# ---------------------------------------------------------------------------
# The traffic-selector-pair buttons: "add another pair" and "remove this pair"
#
# Neither is a save. Both redraw the editor from this POST -- one block more, or one block
# fewer. They land here rather than in edit_tunnel.cgi because they are ordinary submits on
# the ordinary form: steering a button elsewhere with formaction= does not survive the
# themes, so whoever receives the POST has to be able to draw the form. See tunnel-form.pl.
#
# Ahead of check_writable() on purpose: this writes nothing, and a user who cannot save yet
# is better off still being able to build up the form than blocked from editing it.
# Validation is skipped for the same reason -- a half-typed subnet is not an error yet.
#
# Removing only takes a pair off the FORM. It leaves the configuration when the user saves,
# which is what the button's hint says.
# ---------------------------------------------------------------------------
my ($delkid) = map { /^delkid_(\d+)$/ ? $1 : () } keys %in;
if ($in{'addkid'} || defined($delkid)) {
	my $t = $in{'new'} ? &new_tunnel_defaults($backend)
			   : (&get_tunnel($in{'old'}) || &error($text{'edit_egone'}));
	if (defined($delkid)) {
		my $nk = int($in{'nkids'}) || 1;
		$nk = $max_children if ($nk > $max_children);
		&drop_ts_block(\%in, $delkid, $nk) if ($delkid < $nk && $nk > 1);
		}
	&show_tunnel_form($t, $in{'new'} ? 1 : 0, $backend, 1);
	exit;
	}

# Refuse every write while two charons are active. They bind the same kernel XFRM sockets
# and write the same SAD/SPD; neither unit declares Conflicts=, so systemd will not stop
# this. Editing config in that state cannot produce a predictable result.
&check_writable();

# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------
if ($in{'delete'}) {
	my $t = &get_tunnel($in{'old'}) || &error($text{'edit_egone'});
	&lock_file($t->{'file'});
	&delete_tunnel($t);
	&unlock_file($t->{'file'});
	&webmin_log("delete", "tunnel", $t->{'name'});
	&maybe_apply();
	&redirect("");
	exit;
	}

# ---------------------------------------------------------------------------
# Validate
# ---------------------------------------------------------------------------
my $new = $in{'new'};
my $t;
if ($new) {
	$t = { 'backend' => $backend, 'inherited' => { }, 'unknown' => { },
	       'children' => [ { } ], 'local' => { }, 'remote' => { } };
	}
else {
	# Re-read from disk rather than trusting the form: the raw parse tree carries the
	# line offsets the splice-based writer needs, and the file may have changed since
	# the form was rendered.
	$t = &get_tunnel($in{'old'}) || &error($text{'edit_egone'});
	}

# Name.
#
# Only a NEW tunnel submits one. The editor renders the name box disabled once the tunnel
# exists (the name is fixed at creation), and browsers do not submit disabled inputs -- so
# for an existing tunnel $in{'name'} is empty and the name has to come from the hidden
# 'old' field, which is where the editor puts it. save_secret.cgi:23 does the same thing
# for its disabled-when-editing type select.
#
# Validated either way. This is also the command-injection guard: the value reaches
# `ipsec auto --up <name>` and `swanctl --initiate --child <name>`, so constrain it at the
# door regardless of which field it arrived in.
my $name = $new ? $in{'name'} : $in{'old'};
$name =~ /^[A-Za-z0-9][A-Za-z0-9_.\-]*$/ || &error($text{'save_ename'});
$name eq '%default' && &error($text{'save_edefault'});
if ($new || $name ne $in{'old'}) {
	&get_tunnel($name) && &error(&text('save_eexists', $name));
	}
$t->{'name'} = $name;

$in{'kind'} =~ /^(site|roadwarrior)$/ || &error($text{'save_ekind'});
$t->{'kind'} = $in{'kind'};
$t->{'version'} = $in{'version'};

# ---------------------------------------------------------------------------
# Children (traffic-selector pairs)
#
# The editor renders one block per child, plus one more for each click of "add another
# pair". A block counts as a child if it has any traffic selector in it; blocks left blank
# are simply ignored, so overshooting on the button costs nothing. Existing order is
# preserved, because swanctl child order is visible to the peer.
# ---------------------------------------------------------------------------
my @children;
my $nkids = int($in{'nkids'}) || 1;
$nkids = $max_children if ($nkids > $max_children);
for (my $i = 0; $i < $nkids; $i++) {
	# No ts_<i>_del here: removing a pair is now a button that takes the block off the
	# form before it ever reaches this loop, so a pair the user removed simply is not in
	# the POST. The old checkbox only skipped the child on the way through, which the
	# writer then never noticed -- the pair stayed in the config.
	my @lts = &split_list($in{"ts_${i}_local"});
	my @rts = &split_list($in{"ts_${i}_remote"});
	# An empty block is the "add another" slot, left alone. Not an error.
	next if (!@lts && !@rts);

	foreach my $s (@lts, @rts) {
		my $err = &validate_subnet($s);
		$err && &error($err);
		}

	my $ck = { 'local_ts' => \@lts,
		   'remote_ts' => \@rts,
		   'mode' => $in{"ts_${i}_mode"},
		   'esp_proposals' => [ &split_list($in{"ts_${i}_esp"}) ],
		   'strict' => $in{"ts_${i}_strict"},
		   'start_action' => $in{"ts_${i}_start"},
		   'dpd_action' => $in{"ts_${i}_dpd"} };

	# Durations are per child. Validate here so a typo is an error message rather than
	# a charon config-load failure the user has to go and read the log for.
	foreach my $f ('rekey', 'life') {
		my $key = $f eq 'rekey' ? 'rekey_time' : 'life_time';
		if ($in{"ts_${i}_${f}_def"}) { $ck->{$key} = undef; next; }
		my $v = $in{"ts_${i}_${f}"};
		$v =~ s/^\s+|\s+$//g;
		if ($v ne '' && !defined(&parse_duration($v))) {
			&error(&text('save_etime', &html_escape($v)));
			}
		$ck->{$key} = $v eq '' ? undef : $v;
		}
	if (defined($ck->{'rekey_time'}) && defined($ck->{'life_time'}) &&
	    &parse_duration($ck->{'rekey_time'}) >= &parse_duration($ck->{'life_time'})) {
		&error($text{'save_echildrekey'});
		}

	# A child's name is what `swanctl --initiate --child` takes, so it has the same
	# constraints as a tunnel name. Default it from the tunnel, numbering extras so
	# two children never collide.
	my $nm = $in{"ts_${i}_name_def"} ? undef : $in{"ts_${i}_name"};
	if (defined($nm) && $nm ne '') {
		$nm =~ /^[A-Za-z0-9][A-Za-z0-9_.\-]*$/ || &error($text{'save_echildname'});
		$ck->{'name'} = $nm;
		}
	else {
		$ck->{'name'} = @children ? $name."-".(scalar(@children) + 1)
					  : $name;
		}
	push(@children, $ck);
	}
@children || &error($text{'save_enots'});

# Names must be unique within the connection, or swanctl silently keeps only one.
my %seen;
foreach my $ck (@children) {
	$seen{$ck->{'name'}}++ && &error(&text('save_echilddup', &html_escape($ck->{'name'})));
	}

$t->{'children'} = \@children;
my $c = $children[0];

# Endpoints
foreach my $side ('local', 'remote') {
	my $a = $in{$side.'_addrs'};
	$a =~ s/^\s+|\s+$//g;
	if ($side eq 'local' && $a eq '') {
		&error($text{'save_elocaladdr'});
		}
	if ($side eq 'remote' && $a eq '' && $in{'kind'} eq 'site') {
		# A site-to-site tunnel with no remote address has nothing to talk to.
		# A road-warrior one legitimately means "%any".
		&error($text{'save_eremoteaddr'});
		}
	my $err = &validate_endpoint($a);
	$err && &error($err);
	$t->{$side}->{'addrs'} = $a eq '' ? '%any' : $a;
	}

# Auth rounds. Order matters: round 1 then round 2, matching leftauth/leftauth2 and
# swanctl's local-1/local-2.
foreach my $side ('local', 'remote') {
	my @auths;
	foreach my $n ('', '2') {
		my $m = $in{$side.'_auth'.$n};
		next if (!defined($m) || $m eq '');
		push(@auths, {
			'auth' => $m,
			'id' => $n eq '' && !$in{$side.'_id_def'}
				  ? $in{$side.'_id'} : undef,
			'certs' => $n eq '' ? [ &split_list($in{$side.'_cert'}) ] : [ ],
			'cacerts' => $n eq '' ? [ &split_list($in{$side.'_ca'}) ] : [ ],
			'eap_id' => undef });
		}
	@auths || &error(&text('save_enoauth', $text{'edit_h'.$side}));
	$t->{$side}->{'auths'} = \@auths;
	}
$t->{'local'}->{'sourceip'} = $in{'local_sourceip_def'} ? undef : $in{'local_sourceip'};
# An address pool hands virtual IPs to incoming clients, which is a road-warrior thing. On
# a site-to-site link it means nothing -- and it is not merely redundant: the backends
# CLASSIFY a connection with a pool as road-warrior (swanctl-backend.pl:276), so a stray
# pool makes the tunnel read back as road-warrior and silently contradict the kind the user
# just chose. Dropping it here is what makes that radio actually decide the outcome.
$t->{'pools'} = $in{'kind'} eq 'site' ? [ ] : [ &split_list($in{'pools'}) ];

# Crypto
$t->{'proposals'} = [ &split_list($in{'proposals'}) ];
$t->{'ike_strict'} = $in{'ike_strict'};

# Durations. Validate the format here so a typo becomes an error message rather than a
# charon config-load failure the user has to go read the log for.
foreach my $f ('dpd_delay', 'rekey_time', 'life_time') {
	if ($in{$f.'_def'}) {
		$t->{$f} = undef;
		next;
		}
	my $v = $in{$f};
	$v =~ s/^\s+|\s+$//g;
	if ($v ne '' && !defined(&parse_duration($v))) {
		&error(&text('save_etime', &html_escape($v)));
		}
	$t->{$f} = $v eq '' ? undef : $v;
	}
# A soft rekey at or after the hard expiry means the SA can never rekey -- it just dies.
foreach my $p ([ 'rekey_time', 'life_time', 'save_eikerekey' ]) {
	my ($rk, $lf, $msg) = @$p;
	next if (!defined($t->{$rk}) || !defined($t->{$lf}));
	&error($text{$msg}) if (&parse_duration($t->{$rk}) >= &parse_duration($t->{$lf}));
	}

$t->{'dpd_timeout'} = $t->{'dpd_timeout'};
$t->{'mobike'} = $in{'mobike'} eq '' ? undef : $in{'mobike'};
$t->{'encap'} = $in{'encap'} eq '' ? undef : $in{'encap'};

# ---------------------------------------------------------------------------
# Save
# ---------------------------------------------------------------------------
# For a new tunnel this is the file it will land in. Go through swanctl_addfile() rather
# than reading the setting directly, so an addfile outside /etc/swanctl -- which charon
# would silently never load, thanks to AppArmor -- is refused here rather than discovered
# later as a tunnel that saved fine and does nothing.
my $file = $t->{'file'} ||
	   ($backend eq 'swanctl' ? &swanctl_addfile() : $config{'ipsec_conf'});
&lock_file($file);
if ($new) {
	&create_tunnel($t);
	}
else {
	&save_tunnel($t);
	}
&unlock_file($file);

# Inline pre-shared key. Only when the account actually holds the secrets right -- the
# field is gated the same way in the editor, but re-check here so a forged POST cannot
# write key material without it. secrets < 2 => the field is ignored entirely.
# A checked "generate" box wins over any typed value; a blank field leaves the key alone.
#
# Replacing an EXISTING key additionally needs the "change this key" box. The editor locks
# the field until it is ticked, but that lock is browser-side; this is the one that counts,
# so a forged POST -- or a browser that ignores readonly -- cannot overwrite a working
# tunnel's key. The condition mirrors the editor's exactly: locked only when a key is
# already there to protect.
if ($access{'secrets'} == 2) {
	my $psk = $in{'psk_gen'} ? &generate_psk() : $in{'psk'};
	my $locked = &find_tunnel_psk([ &tunnel_identities($t) ]) && !$in{'psk_edit'};
	&set_tunnel_psk($t, $psk) if (defined($psk) && $psk ne '' && !$locked);
	}

&webmin_log($new ? "create" : "modify", "tunnel", $t->{'name'}, \%in);
&maybe_apply();
&redirect("");

# maybe_apply()
# Applies the configuration if the user asked for it. This is the non-disruptive reload
# (swanctl --load-all / ipsec reload), never a daemon restart.
sub maybe_apply
{
return if (!$in{'apply'} || !$access{'apply'});
my $err = &apply_config();
&error(&text('save_eapply', $err)) if ($err);
}
