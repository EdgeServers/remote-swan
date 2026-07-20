# tunnel-form.pl
# The tunnel editor form, as a callable renderer.
#
# This lives outside edit_tunnel.cgi because TWO scripts draw it: edit_tunnel.cgi for a
# normal edit, and save_tunnel.cgi when "add another traffic selector pair" is clicked --
# that button submits the ordinary form to the ordinary place, and save_tunnel.cgi hands
# the POST straight back here with one more block instead of saving.
#
# Routing the button around save_tunnel.cgi with an HTML formaction= was tried first and
# does not survive the themes: authentic-theme's theme_ui_submit (authentic.pl:934) drops
# the attribute, and its JavaScript submits forms programmatically to form.action anyway.
# Whoever owns the POST has to be able to redraw the form, so it has to be shareable.
#
# The tabs are named for how a VPN request form is organised -- General, Phase 1 (IKE),
# Phase 2 (IPsec), Advanced -- rather than for StrongSwan's own internal structure. That
# is deliberate: essentially every site-to-site VPN starts as a form laid out exactly this
# way, and matching it removes a translation step. Each field also carries a ? tooltip
# naming the form row it corresponds to.
#
# Road-warrior and site-to-site are the same form: the 'kind' radio drives which fields
# make sense, since they differ by only a handful of settings and maintaining two editors
# would guarantee they drift apart.

# show_tunnel_form(&tunnel, new?, backend, repost?)
# Prints the whole page: header, form, tabs, footer.
#
# repost=1 means the caller is handing back a POST of this very form (the "add another
# pair" round-trip), so every field is redrawn from %in rather than from the tunnel and
# nothing typed on any tab is lost. $repost is a package global on purpose -- fv()/fv_opt()
# below read it, and they are called from a few hundred places.
sub show_tunnel_form
{
my ($t, $new, $backend, $rp) = @_;
$repost = $rp ? 1 : 0;
&ui_print_header($new ? undef : &html_escape($t->{'name'}),
		 $new ? $text{'edit_title1'} : $text{'edit_title2'},
		 "", "edit_tunnel", 1, 0, 0,
		 $new ? undef : &tunnel_status_link($t));

# A read-only user gets the form with everything disabled rather than a bare refusal --
# seeing the configuration is useful even without the right to change it.
my $ro = $access{'tunnels'} < 2 ? 1 : 0;

print &ui_form_start("save_tunnel.cgi", "post");
print &ui_hidden("old", $t->{'name'});
print &ui_hidden("new", $new);

# The first submit control in document order is what Enter in a textbox activates, and the
# "add another pair" button below would otherwise claim it -- turning Enter into "add a
# block" instead of "save". Plant an unnamed submit here to win that race: being unnamed,
# its POST is byte-identical to clicking Save.
print "<input type='submit' tabindex='-1' value=\"".
      &quote_escape($new ? $text{'create'} : $text{'save'})."\" ".
      "style='position:absolute;left:-9999px;width:1px;height:1px'>\n" if (!$ro);

my @tabs = ( [ 'general',  $text{'edit_tgeneral'} ],
	     [ 'phase1',   $text{'edit_tphase1'} ],
	     [ 'phase2',   $text{'edit_tphase2'} ],
	     [ 'advanced', $text{'edit_tadvanced'} ] );
# A repost came from the "add another pair" button, so land back on the tab holding the
# block that was just added rather than sending the user back to General.
print &ui_tabs_start(\@tabs, "tabs", $repost ? "phase2" : "general", 1);

# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "general");
# ---------------------------------------------------------------------------
print &ui_table_start($text{'edit_hgeneral'}, undef, 2);

print &ui_table_row(&hl('edit_name'),
	&ui_textbox("name", $new ? &fv('name', $t->{'name'}) : $t->{'name'}, 30, $ro || !$new).
	($new ? "" : " <i>".$text{'edit_namefixed'}."</i>"));

# Road-warrior vs site-to-site. This drives which fields on the Phase 1 tab apply.
print &ui_table_row(&hl('edit_kind'),
	&ui_radio("kind", &fv('kind', $t->{'kind'}),
		  [ [ 'site', $text{'kind_site'}." - ".$text{'edit_kindsite'} ],
		    [ 'roadwarrior', $text{'kind_roadwarrior'}." - ".
				     $text{'edit_kindrw'} ] ], $ro).
	"<br>".$text{'edit_kindhint'});

print &ui_table_row(&hl('edit_version'),
	&ui_select("version", &fv('version', $t->{'version'}),
		   [ [ 0, $text{'edit_verany'} ], [ 2, "IKEv2" ], [ 1, "IKEv1" ] ],
		   1, 0, 0, $ro).&inherited_note($t, 'keyexchange'));

print &ui_table_row(&hl('edit_dpddelay'),
	&ui_opt_textbox("dpd_delay", &fv_opt('dpd_delay', $t->{'dpd_delay'}), 10, $text{'edit_dpddef'},
			undef, $ro).
	" ".$text{'edit_timehint'}.&inherited_note($t, 'dpddelay'));

print &ui_table_end();
print &ui_tabs_end_tab("tabs", "general");

# ---------------------------------------------------------------------------
# Phase 1 (IKE) -- everything that authenticates the two gateways to each other and
# negotiates the IKE SA. On a VPN form this is the whole "Phase 1" block plus the
# per-side peer addresses and identities.
#
# Local and Remote are rendered as two stacked sections here rather than side by side:
# ui_table is a label->field grid and cannot column two sets of pairs cleanly. The two
# sides use ONE renderer regardless -- they are symmetric in both backends (left/right in
# stroke, local/remote in swanctl), and writing it twice would guarantee they drift.
# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "phase1");

foreach my $side ('local', 'remote') {
	my $s = $t->{$side};
	my $p = $side eq 'local' ? 'left' : 'right';
	my $a0 = $s->{'auths'}->[0] || { 'certs' => [], 'cacerts' => [] };
	my $a1 = $s->{'auths'}->[1];

	print &ui_table_start($text{'edit_h'.$side}, undef, 2);

	print &ui_table_row(&hl('edit_addr'),
		&ui_textbox($side."_addrs", &fv($side."_addrs", $s->{'addrs'}), 40, $ro).
		# %defaultroute is legal only on the ipsec.conf backend, so only offer it there
		# -- suggesting it on swanctl is how tunnels ended up unable to resolve it.
		" ".($backend eq 'swanctl' ? $text{'edit_addrhint'}
					   : $text{'edit_addrhintstroke'}).
		&inherited_note($t, $p));

	print &ui_table_row(&hl('edit_id'),
		&ui_opt_textbox($side."_id", &fv_opt($side."_id", $a0->{'id'}),
				40, $text{'edit_idauto'},
				undef, $ro).
		" ".$text{'edit_idhint'}.&inherited_note($t, $p.'id'));

	print &ui_table_hr();

	# Auth round 1
	print &ui_table_row(&hl('edit_auth1'),
		&ui_select($side."_auth", &fv($side."_auth", $a0->{'auth'}),
			   [ &auth_options() ], 1, 0, 1, $ro).
		&inherited_note($t, $p.'auth'));
	print &ui_table_row(&hl('edit_cert'),
		&ui_textbox($side."_cert",
			    &fv($side."_cert", join(", ", @{$a0->{'certs'} || []})), 40, $ro).
		" ".$text{'edit_certhint'});
	print &ui_table_row(&hl('edit_ca'),
		&ui_textbox($side."_ca",
			    &fv($side."_ca", join(", ", @{$a0->{'cacerts'} || []})), 40, $ro));

	# Auth round 2. swanctl allows N rounds; ipsec.conf allows exactly 2 per side
	# (leftauth/leftauth2), so the editor offers 2 and the stroke writer refuses more.
	print &ui_table_row(&hl('edit_auth2'),
		&ui_select($side."_auth2", &fv($side."_auth2", $a1 ? $a1->{'auth'} : ''),
			   [ &auth_options() ], 1, 0, 1, $ro).
		" ".$text{'edit_auth2hint'}.&inherited_note($t, $p.'auth2'));

	if ($side eq 'remote') {
		# Road-warrior only: the address pool clients are assigned from. Shown on a
		# site-to-site tunnel too, but saying what will happen -- save_tunnel.cgi
		# discards it, because a pool present in the config reclassifies the whole
		# connection as road-warrior.
		my $sitekind = &fv('kind', $t->{'kind'}) eq 'site';
		print &ui_table_row(&hl('edit_pools'),
			&ui_textbox("pools", &fv("pools", join(", ", @{$t->{'pools'} || []})),
				    40, $ro).
			" ".($sitekind ? $text{'edit_poolssite'} : $text{'edit_poolshint'}));
		}
	else {
		print &ui_table_row(&hl('edit_sourceip'),
			&ui_opt_textbox("local_sourceip",
					&fv_opt("local_sourceip", $s->{'sourceip'}), 30,
					$text{'edit_none'}, undef, $ro).
			" ".$text{'edit_sourceiphint'});
		}

	print &ui_table_end();
	}

# Pre-shared key. The key is a secret, stored separately (its own ACL), but choosing PSK
# auth with nowhere to type the key is a dead end -- so it can be entered here.
#
# Shown only when PSK is actually in use, and only WRITABLE with the secrets right: this
# does not relax the secrets ACL. Without it, the field becomes a signpost so the option
# never silently vanishes (which is exactly what confused people before).
#
# On a repost this follows the FORM, not the disk: someone who switches an auth method to
# PSK and then adds a traffic selector pair would otherwise find the key field they are
# about to need has silently vanished.
my $uses_psk;
if ($repost) {
	$uses_psk = grep { ($_ || '') eq 'psk' }
			 map { $in{$_} } qw(local_auth local_auth2
					    remote_auth remote_auth2);
	}
else {
	$uses_psk = grep { ($_->{'auth'} || '') eq 'psk' }
			 (@{$t->{'local'}->{'auths'} || []},
			  @{$t->{'remote'}->{'auths'} || []});
	$uses_psk ||= $new;   # a fresh tunnel defaults both sides to PSK
	}
if ($uses_psk) {
	print &ui_table_start($text{'edit_hpsk'}, undef, 2);
	if ($access{'secrets'} == 2) {
		my $have = !$new && &find_tunnel_psk([ &tunnel_identities($t) ]);
		# When a key is already set, the field starts locked and a checkbox unlocks it.
		# A working tunnel's key is not something to overwrite by brushing past the
		# field, and the box makes replacing it a decision rather than an accident.
		# There is nothing to protect when no key exists yet, so it stays open.
		my $lock = $have && !($repost && $in{'psk_edit'}) ? 1 : 0;
		# READONLY, not disabled. A disabled input is not submitted at all, which is
		# exactly how "saving an existing tunnel" was broken for every release up to
		# 1.4 -- see save_tunnel.cgi's name handling. Readonly still posts.
		#
		# A typed key is carried back across an "add pair" round-trip. That echoes it
		# into the response HTML, which the POST already carried over the same
		# connection -- and losing it silently is the worse failure, since the save
		# path ignores an empty psk and would quietly leave the old key in place.
		print &ui_table_row(&hl('edit_psk'),
			&ui_password("psk", $repost ? $in{'psk'} : undef, 40, 0, 200,
				     "autocomplete=off".($lock ? " readonly" : "")).
			($have ? "<br>".&ui_checkbox("psk_edit", 1, $text{'edit_pskedit'},
						     $repost && $in{'psk_edit'} ? 1 : 0)
			       : "").
			"<br>".&ui_checkbox("psk_gen", 1, $text{'edit_pskgen'},
					    $repost && $in{'psk_gen'} ? 1 : 0).
			"<br><i>".($have ? $text{'edit_pskhave'} : $text{'edit_psknone'})."</i>".
			($have ? &psk_lock_script() : ""));
		}
	else {
		# View-only or no secrets access: explain where the key lives instead of
		# leaving the field mysteriously absent.
		my $where = $access{'secrets'}
			? &ui_link("list_secrets.cgi", $text{'index_secrets'})
			: "<b>".&html_escape($text{'index_secrets'})."</b>";
		print &ui_table_row($text{'edit_psk'},
			"<i>".&text('edit_pskacl', $where)."</i>");
		}
	print &ui_table_end();
	}

# Phase 1 algorithms -- the IKE SA. On a form this is Phase 1 Encryption / Hashing / DH
# Group (one proposal string) and Phase 1 Lifetime.
print &ui_table_start($text{'edit_hphase1alg'}, undef, 2);

print &ui_table_row(&hl('edit_ike'),
	&ui_textbox("proposals", &fv("proposals", join(", ", @{$t->{'proposals'} || []})),
		    50, $ro).
	" ".$text{'edit_propshint'}.&inherited_note($t, 'ike'));
print &ui_table_row(&hl('edit_ikestrict'),
	&ui_yesno_radio("ike_strict", &fv("ike_strict", $t->{'ike_strict'} ? 1 : 0),
			1, 0, $ro).
	" ".$text{'edit_stricthint'});

# The model holds swanctl semantics: rekey_time is the SOFT rekey point, life_time the
# HARD expiry. On the stroke backend these convert to/from ikelifetime + rekeymargin.
# A form's single "Lifetime" is the rekey point; the tooltips say to leave delete-after
# on Default, because setting both silently changes rekey behaviour.
print &ui_table_row(&hl('edit_ikerekey'),
	&ui_opt_textbox("rekey_time", &fv_opt("rekey_time", $t->{'rekey_time'}),
			10, $text{'edit_deflt'},
			undef, $ro)." ".$text{'edit_timehint'}.
	&inherited_note($t, 'ikelifetime'));
print &ui_table_row(&hl('edit_ikelife'),
	&ui_opt_textbox("life_time", &fv_opt("life_time", $t->{'life_time'}),
			10, $text{'edit_deflt'},
			undef, $ro)." ".$text{'edit_timehint'});
print &ui_table_end();
print &ui_tabs_end_tab("tabs", "phase1");

# ---------------------------------------------------------------------------
# Phase 2 (IPsec) -- one block per child SA. On a form this is the whole Phase 2 block
# plus the encryption domains (traffic selectors).
#
# A child is a traffic-selector pair plus the ESP settings that apply to it. swanctl
# allows N children per connection, and a peer that keeps a separate Phase 2 per network
# pair (FortiGate does) requires exactly that -- so a child is edited here, as the single
# unit it actually is.
#
# No JavaScript: existing children render as filled blocks, and "add another pair" is a
# submit button that posts the form back to this page, which redraws it from the POST with
# one more empty block. Click it as many times as there are pairs to add. save_tunnel.cgi
# keeps any block with traffic selectors in it and ignores the ones left blank, so
# overshooting costs nothing. That is the long-standing Webmin idiom and it degrades
# honestly -- at the price of a page load per pair.
# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "phase2");

my @kids = @{$t->{'children'} || []};
@kids = ( { 'mode' => 'tunnel', 'strict' => 1, 'start_action' => 'start' } ) if (!@kids);

# ipsec.conf has no way to express a second selector pair on one conn: it is one conn,
# one pair. Rather than offer an "add" block that could only fail on save, say so.
my $multi = $backend eq 'swanctl';
if (!$multi) {
	print &ui_alert_box($text{'edit_netsstroke'}, 'info');
	}

# How many blocks exist on disk, as opposed to how many are being rendered. Everything
# that only makes sense for a saved child -- the inherited-from-%default notes, the delete
# checkbox -- keys off this rather than off the render count.
my $nondisk = scalar(@{$t->{'children'} || []});

# Each click of the button adds one. The clamp is not a UX limit anyone will reach; nkids
# is attacker-controlled input driving a render loop, and unbounded here means unbounded
# work per request.
# Only the Add button grows the form. A Remove repost arrives with nkids already reduced
# and the surviving blocks renumbered by drop_ts_block(), so it must be taken as-is --
# adding one here would put the block straight back as an empty one.
my $nblocks = $repost ? int($in{'nkids'}) + ($in{'addkid'} ? 1 : 0)
		      : ($multi ? scalar(@kids) : 1);
$nblocks = 1 if ($nblocks < 1 || !$multi);
$nblocks = $max_children if ($nblocks > $max_children);
print &ui_hidden("nkids", $nblocks);

for (my $i = 0; $i < $nblocks; $i++) {
	# A block the user explicitly asked for defaults to start_action 'start': they added
	# it in order to carry traffic, and 'none' would mean it never comes up. These
	# defaults are also what fv() falls back to for a block that posted no values.
	my $k = $kids[$i] || { 'mode' => 'tunnel', 'strict' => 1, 'start_action' => 'start' };
	my $ondisk = $i < $nondisk;
	print &ui_table_start(&text('edit_netsn', $i + 1,
				    $ondisk && $kids[$i]->{'name'}
				      ? "<tt>".&html_escape($kids[$i]->{'name'})."</tt>" : ""),
			      undef, 2);

	print &ui_table_row(&hl('edit_ts_local'),
		&ui_textbox("ts_${i}_local",
			    &fv("ts_${i}_local", join(", ", @{$k->{'local_ts'} || []})),
			    50, $ro).
		" ".$text{'edit_tshint'}.
		($ondisk ? &inherited_note($t, 'leftsubnet') : ""));
	print &ui_table_row(&hl('edit_ts_remote'),
		&ui_textbox("ts_${i}_remote",
			    &fv("ts_${i}_remote", join(", ", @{$k->{'remote_ts'} || []})),
			    50, $ro).
		" ".$text{'edit_tshint'}.
		($ondisk ? &inherited_note($t, 'rightsubnet') : ""));

	print &ui_table_row(&hl('edit_esp'),
		&ui_textbox("ts_${i}_esp",
			    &fv("ts_${i}_esp", join(", ", @{$k->{'esp_proposals'} || []})),
			    50, $ro).
		" ".$text{'edit_propshint'}.
		($ondisk ? &inherited_note($t, 'esp') : ""));
	print &ui_table_row(&hl('edit_espstrict'),
		&ui_yesno_radio("ts_${i}_strict", &fv("ts_${i}_strict", $k->{'strict'} ? 1 : 0),
				1, 0, $ro).
		" ".$text{'edit_stricthint'});

	print &ui_table_row(&hl('edit_start'),
		&ui_select("ts_${i}_start", &fv("ts_${i}_start", $k->{'start_action'}),
			   [ [ 'start', $text{'edit_startstart'} ],
			     [ 'trap',  $text{'edit_starttrap'} ],
			     [ 'none',  $text{'edit_startnone'} ] ], 1, 0, 0, $ro).
		($ondisk ? &inherited_note($t, 'auto') : ""));

	print &ui_table_row(&hl('edit_dpdaction'),
		&ui_select("ts_${i}_dpd", &fv("ts_${i}_dpd", $k->{'dpd_action'}),
			   [ [ '', $text{'edit_dpdnone'} ], [ 'clear', 'clear' ],
			     [ 'hold', 'hold' ], [ 'restart', 'restart' ],
			     [ 'trap', 'trap' ] ], 1, 0, 1, $ro).
		($ondisk ? &inherited_note($t, 'dpdaction') : ""));

	print &ui_table_row(&hl('edit_mode'),
		&ui_select("ts_${i}_mode", &fv("ts_${i}_mode", $k->{'mode'} || 'tunnel'),
			   [ [ 'tunnel', $text{'edit_modetunnel'} ],
			     [ 'transport', $text{'edit_modetransport'} ],
			     [ 'pass', $text{'edit_modepass'} ],
			     [ 'drop', $text{'edit_modedrop'} ] ], 1, 0, 0, $ro).
		($ondisk ? &inherited_note($t, 'type') : ""));

	print &ui_table_row(&hl('edit_childrekey'),
		&ui_opt_textbox("ts_${i}_rekey",
				&fv_opt("ts_${i}_rekey",
					$i == 0 ? ($k->{'rekey_time'} || $t->{'child_rekey_time'})
						: $k->{'rekey_time'}),
				10, $text{'edit_deflt'}, undef, $ro)." ".$text{'edit_timehint'}.
		($ondisk ? &inherited_note($t, 'keylife') : ""));
	print &ui_table_row(&hl('edit_childlife'),
		&ui_opt_textbox("ts_${i}_life",
				&fv_opt("ts_${i}_life",
					$i == 0 ? ($k->{'life_time'} || $t->{'child_life_time'})
						: $k->{'life_time'}),
				10, $text{'edit_deflt'}, undef, $ro)." ".$text{'edit_timehint'});

	# The name is what swanctl calls the child SA, and what `swanctl --initiate --child`
	# takes. Only worth showing once there is more than one to tell apart.
	if ($multi && ($ondisk || $nblocks > 1)) {
		print &ui_table_row(&hl('edit_netsname'),
			&ui_opt_textbox("ts_${i}_name", &fv_opt("ts_${i}_name", $k->{'name'}), 30,
					$text{'edit_netsnameauto'}, undef, $ro).
			" ".$text{'edit_netsnamehint'});
		}

	# Remove. Symmetric with "add another pair": an ordinary submit that save_tunnel.cgi
	# turns straight back into a redraw, so the block disappears immediately rather than
	# on some later save. Offered on any block once there are two, including one just
	# added -- clicking Add by mistake should be undoable.
	#
	# The last pair has no Remove: a tunnel with no traffic selectors is refused on save
	# (save_enots), so offering it would only lead to an error.
	if ($multi && $nblocks > 1 && !$ro) {
		print &ui_table_row($text{'edit_netsdel'},
			&ui_submit($text{'edit_netsdelgo'}, "delkid_${i}")." ".
			$text{'edit_netsdelhint'});
		}

	print &ui_table_end();
	}

# The button. An ordinary submit posting to the ordinary place -- save_tunnel.cgi sees
# 'addkid', declines to save, and calls this renderer again with one more block. Nothing
# theme-specific, because nothing here depends on the browser honouring formaction.
if ($multi && !$ro && $nblocks < $max_children) {
	print &ui_submit($text{'edit_netsadd'}, "addkid"),"\n";
	}
print &ui_tabs_end_tab("tabs", "phase2");

# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "advanced");
# ---------------------------------------------------------------------------
print &ui_table_start($text{'edit_hadvanced'}, undef, 2);

print &ui_table_row(&hl('edit_mobike'),
	&ui_select("mobike", &fv("mobike", defined($t->{'mobike'}) ? $t->{'mobike'} : ''),
		   [ [ '', $text{'edit_deflt'} ], [ 1, $text{'yes'} ],
		     [ 0, $text{'no'} ] ], 1, 0, 0, $ro).&inherited_note($t, 'mobike'));

print &ui_table_row(&hl('edit_encap'),
	&ui_select("encap", &fv("encap", defined($t->{'encap'}) ? $t->{'encap'} : ''),
		   [ [ '', $text{'edit_deflt'} ], [ 1, $text{'yes'} ],
		     [ 0, $text{'no'} ] ], 1, 0, 0, $ro).&inherited_note($t, 'forceencaps'));

print &ui_table_end();

# The 'unknown' bucket, rendered read-only.
#
# This is the visible proof of the round-trip guarantee: these are the directives
# remotSwan found, does not model, and will not touch. Showing them is what earns trust
# from someone who hand-tuned this file -- otherwise they have to take it on faith.
if (%{$t->{'unknown'}}) {
	print &ui_table_start($text{'edit_hunknown'}, undef, 2);
	my $txt = join("\n", map { my $k = $_;
				   map { "$k=$_" } split(/\0/, $t->{'unknown'}->{$k}) }
			     sort keys %{$t->{'unknown'}});
	print &ui_table_row(undef,
		$text{'edit_unknowndesc'}."<br>\n".
		&ui_textarea("unknown_ro", $txt, 6, 60, undef, 1), 2);
	print &ui_table_end();
	}

if (%{$t->{'inherited'}}) {
	print &ui_table_start($text{'edit_hinherited'}, undef, 2);
	my $txt = join("\n", map { "$_ (from ".$t->{'inherited'}->{$_}.")" }
			     sort keys %{$t->{'inherited'}});
	print &ui_table_row(undef,
		$text{'edit_inheriteddesc'}."<br>\n".
		&ui_textarea("inherited_ro", $txt, 5, 60, undef, 1), 2);
	print &ui_table_end();
	}

print &ui_tabs_end_tab("tabs", "advanced");
print &ui_tabs_end();

if (!$ro) {
	my @b;
	push(@b, [ undef, $new ? $text{'create'} : $text{'save'} ]);
	push(@b, [ 'apply', $text{'edit_saveapply'} ]) if ($access{'apply'});
	push(@b, [ 'delete', $text{'delete'} ]) if (!$new);
	print &ui_form_end(\@b);
	}
else {
	print &ui_form_end();
	}

print "<p>",&ui_link("export.cgi?name=".&urlize($t->{'name'})."&show=1",
		     $text{'export_link'}),"</p>\n" if (!$new && $access{'tunnels'});

&ui_print_footer("", $text{'index_return'});
}

# fv(name, saved)
# The value to render into a field: what the form posted back if this is a repost, and
# what the tunnel holds otherwise.
#
# Falling back on ABSENT rather than merely on !$repost is the whole trick. A block the
# user just added by clicking the button posted no values at all, so $in{...} for its
# fields is undef -- and undef through ui_yesno_radio() renders with NEITHER radio
# selected, which posts nothing and would silently flip "strict" from yes to no. Falling
# back to the caller's saved value means the synthetic per-block default hash supplies the
# new block's values, and no call site needs to special-case it.
#
# Checkboxes must NOT use this: for them absent legitimately means unchecked.
sub fv
{
my ($name, $saved) = @_;
return (!$repost || !defined($in{$name})) ? $saved : $in{$name};
}

# psk_lock_script()
# Unlocks the pre-shared key field when its "change this key" box is ticked.
#
# Elements are found by NAME, never by id: authentic-theme rewrites ids, appending a
# per-call suffix (authentic.pl's ui_textarea/ui_submit do exactly that), so
# getElementById is not dependable here. Names are what the form submits under and no theme
# touches them.
#
# The lock is a convenience, not the control. save_tunnel.cgi re-checks psk_edit before
# writing a key, so a forged POST or a browser that ignores readonly changes nothing --
# which is also why disabling JavaScript costs the user only the grey-out, not the guard.
sub psk_lock_script
{
return <<'EOF';
<noscript><i>&nbsp;(enable JavaScript to unlock this field, or clear the key from Secrets and keys)</i></noscript>
<script>
(function() {
var f = document.getElementsByName('psk_edit')[0];
if (!f || !f.form) { return; }
var sync = function() {
	var p = f.form.elements['psk'];
	if (!p) { return; }
	p.readOnly = !f.checked;
	p.style.background = f.checked ? '' : '#eee';
	if (!f.checked) { p.value = ''; }
	};
f.onclick = sync;
sync();
})();
</script>
EOF
}

# drop_ts_block(&in, i, nkids)
# Take traffic selector block <i> out of a posted form, closing the gap.
#
# The blocks are addressed by index (ts_0_*, ts_1_*, ...) and the renderer draws 0..nkids-1,
# so a hole would render as an empty block rather than as nothing. Everything above the
# removed index shifts down one.
sub drop_ts_block
{
my ($in, $i, $nkids) = @_;
delete $in->{$_} foreach (grep { /^ts_${i}_/ } keys %$in);
foreach my $n ($i + 1 .. $nkids - 1) {
	foreach my $k (grep { /^ts_${n}_/ } keys %$in) {
		my $to = $k;
		$to =~ s/^ts_${n}_/"ts_".($n - 1)."_"/e;
		$in->{$to} = delete $in->{$k};
		}
	}
$in->{'nkids'} = $nkids - 1;
}

# fv_opt(name, saved)
# fv() for a ui_opt_textbox pair, where the companion <name>_def checkbox -- not the
# textbox -- says whether the value is in force. undef means "use the default".
sub fv_opt
{
my ($name, $saved) = @_;
return (!$repost || !defined($in{$name."_def"})) ? $saved
       : ($in{$name."_def"} ? undef : $in{$name});
}


# hl(key)
# A row label with its per-field ? tooltip appended. The tooltip text lives in
# <key>_help. This is where the form vocabulary lives -- the field label is the module's
# term, the tooltip names the form row it maps to.
sub hl
{
my ($key) = @_;
my $help = $text{$key.'_help'};
return $text{$key}.($help ne '' ? &ui_help($help) : "");
}

# tunnel_status_link(&tunnel)
# Header link to bring this tunnel up or down, when the daemon is running.
sub tunnel_status_link
{
my ($t) = @_;
return undef if (!$access{'up'} || !&is_running());
my @sas = &list_sas();
my $st = &tunnel_status($t->{'name'}, \@sas);
my $u = &urlize($t->{'name'});
return $st eq 'up' ? "<a href='down.cgi?name=$u'>".$text{'edit_down'}."</a>"
		   : "<a href='up.cgi?name=$u'>".$text{'edit_up'}."</a>";
}

1;
