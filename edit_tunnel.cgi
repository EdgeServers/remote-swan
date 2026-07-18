#!/usr/bin/perl
# edit_tunnel.cgi
# Editor for one tunnel, new or existing.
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

require './remotswan-lib.pl';
&ReadParse();

$access{'tunnels'} || &error($text{'edit_ecannot'});
my $backend = &detect_backend() || &error($text{'edit_ebackend'});

my ($t, $new);
if ($in{'new'}) {
	$new = 1;
	# Sensible defaults for a fresh site-to-site tunnel.
	$t = { 'name' => '',
	       'backend' => $backend,
	       'kind' => 'site',
	       'version' => 2,
	       'local'  => { 'addrs' => '%defaultroute',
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
else {
	$t = &get_tunnel($in{'name'}) || &error($text{'edit_egone'});
	$t->{'kind'} eq 'default' && &error($text{'edit_edefault'});
	}
my $c = $t->{'children'}->[0] || { };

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

my @tabs = ( [ 'general',  $text{'edit_tgeneral'} ],
	     [ 'phase1',   $text{'edit_tphase1'} ],
	     [ 'phase2',   $text{'edit_tphase2'} ],
	     [ 'advanced', $text{'edit_tadvanced'} ] );
print &ui_tabs_start(\@tabs, "tabs", "general", 1);

# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "general");
# ---------------------------------------------------------------------------
print &ui_table_start($text{'edit_hgeneral'}, undef, 2);

print &ui_table_row(&hl('edit_name'),
	&ui_textbox("name", $t->{'name'}, 30, $ro || !$new).
	($new ? "" : " <i>".$text{'edit_namefixed'}."</i>"));

# Road-warrior vs site-to-site. This drives which fields on the Phase 1 tab apply.
print &ui_table_row(&hl('edit_kind'),
	&ui_radio("kind", $t->{'kind'},
		  [ [ 'site', $text{'kind_site'}." - ".$text{'edit_kindsite'} ],
		    [ 'roadwarrior', $text{'kind_roadwarrior'}." - ".
				     $text{'edit_kindrw'} ] ], 0, $ro));

print &ui_table_row(&hl('edit_version'),
	&ui_select("version", $t->{'version'},
		   [ [ 0, $text{'edit_verany'} ], [ 2, "IKEv2" ], [ 1, "IKEv1" ] ],
		   1, 0, 0, $ro).&inherited_note($t, 'keyexchange'));

print &ui_table_row(&hl('edit_dpddelay'),
	&ui_opt_textbox("dpd_delay", $t->{'dpd_delay'}, 10, $text{'edit_dpddef'},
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
		&ui_textbox($side."_addrs", $s->{'addrs'}, 40, $ro).
		" ".$text{'edit_addrhint'}.&inherited_note($t, $p));

	print &ui_table_row(&hl('edit_id'),
		&ui_opt_textbox($side."_id", $a0->{'id'}, 40, $text{'edit_idauto'},
				undef, $ro).
		" ".$text{'edit_idhint'}.&inherited_note($t, $p.'id'));

	print &ui_table_hr();

	# Auth round 1
	print &ui_table_row(&hl('edit_auth1'),
		&ui_select($side."_auth", $a0->{'auth'}, [ &auth_options() ], 1, 0, 1, $ro).
		&inherited_note($t, $p.'auth'));
	print &ui_table_row(&hl('edit_cert'),
		&ui_textbox($side."_cert", join(", ", @{$a0->{'certs'} || []}), 40, $ro).
		" ".$text{'edit_certhint'});
	print &ui_table_row(&hl('edit_ca'),
		&ui_textbox($side."_ca", join(", ", @{$a0->{'cacerts'} || []}), 40, $ro));

	# Auth round 2. swanctl allows N rounds; ipsec.conf allows exactly 2 per side
	# (leftauth/leftauth2), so the editor offers 2 and the stroke writer refuses more.
	print &ui_table_row(&hl('edit_auth2'),
		&ui_select($side."_auth2", $a1 ? $a1->{'auth'} : '',
			   [ &auth_options() ], 1, 0, 1, $ro).
		" ".$text{'edit_auth2hint'}.&inherited_note($t, $p.'auth2'));

	if ($side eq 'remote') {
		# Road-warrior only: the address pool clients are assigned from.
		print &ui_table_row(&hl('edit_pools'),
			&ui_textbox("pools", join(", ", @{$t->{'pools'} || []}), 40, $ro).
			" ".$text{'edit_poolshint'});
		}
	else {
		print &ui_table_row(&hl('edit_sourceip'),
			&ui_opt_textbox("local_sourceip", $s->{'sourceip'}, 30,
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
my $uses_psk = grep { ($_->{'auth'} || '') eq 'psk' }
		    (@{$t->{'local'}->{'auths'} || []}, @{$t->{'remote'}->{'auths'} || []});
$uses_psk ||= $new;   # a fresh tunnel defaults both sides to PSK
if ($uses_psk) {
	print &ui_table_start($text{'edit_hpsk'}, undef, 2);
	if ($access{'secrets'} == 2) {
		my $have = !$new && &find_tunnel_psk([ &tunnel_identities($t) ]);
		print &ui_table_row(&hl('edit_psk'),
			&ui_password("psk", undef, 40, 0, 200, "autocomplete=off").
			"<br>".&ui_checkbox("psk_gen", 1, $text{'edit_pskgen'}, 0).
			"<br><i>".($have ? $text{'edit_pskhave'} : $text{'edit_psknone'})."</i>");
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
	&ui_textbox("proposals", join(", ", @{$t->{'proposals'} || []}), 50, $ro).
	" ".$text{'edit_propshint'}.&inherited_note($t, 'ike'));
print &ui_table_row(&hl('edit_ikestrict'),
	&ui_yesno_radio("ike_strict", $t->{'ike_strict'} ? 1 : 0, 1, 0, $ro).
	" ".$text{'edit_stricthint'});

# The model holds swanctl semantics: rekey_time is the SOFT rekey point, life_time the
# HARD expiry. On the stroke backend these convert to/from ikelifetime + rekeymargin.
# A form's single "Lifetime" is the rekey point; the tooltips say to leave delete-after
# on Default, because setting both silently changes rekey behaviour.
print &ui_table_row(&hl('edit_ikerekey'),
	&ui_opt_textbox("rekey_time", $t->{'rekey_time'}, 10, $text{'edit_deflt'},
			undef, $ro)." ".$text{'edit_timehint'}.
	&inherited_note($t, 'ikelifetime'));
print &ui_table_row(&hl('edit_ikelife'),
	&ui_opt_textbox("life_time", $t->{'life_time'}, 10, $text{'edit_deflt'},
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
# No JavaScript: existing children render as filled blocks and one empty block is always
# appended for adding another. save_tunnel.cgi keeps any block with traffic selectors in
# it. That is the long-standing Webmin idiom and it degrades honestly.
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

my $nblocks = $multi ? scalar(@kids) + 1 : 1;
print &ui_hidden("nkids", $nblocks);

for (my $i = 0; $i < $nblocks; $i++) {
	my $k = $kids[$i] || { 'mode' => 'tunnel', 'strict' => 1, 'start_action' => 'none' };
	my $isnew = $i >= scalar(@kids);
	my $hdr = $isnew ? $text{'edit_netsadd'}
			 : &text('edit_netsn', $i + 1,
				 $k->{'name'} ? "<tt>".&html_escape($k->{'name'})."</tt>" : "");
	print &ui_table_start($hdr, undef, 2);

	print &ui_table_row(&hl('edit_ts_local'),
		&ui_textbox("ts_${i}_local", join(", ", @{$k->{'local_ts'} || []}), 50, $ro).
		" ".$text{'edit_tshint'}.
		($isnew ? "" : &inherited_note($t, 'leftsubnet')));
	print &ui_table_row(&hl('edit_ts_remote'),
		&ui_textbox("ts_${i}_remote", join(", ", @{$k->{'remote_ts'} || []}), 50, $ro).
		" ".$text{'edit_tshint'}.
		($isnew ? "" : &inherited_note($t, 'rightsubnet')));

	print &ui_table_row(&hl('edit_esp'),
		&ui_textbox("ts_${i}_esp", join(", ", @{$k->{'esp_proposals'} || []}), 50, $ro).
		" ".$text{'edit_propshint'}.
		($isnew ? "" : &inherited_note($t, 'esp')));
	print &ui_table_row(&hl('edit_espstrict'),
		&ui_yesno_radio("ts_${i}_strict", $k->{'strict'} ? 1 : 0, 1, 0, $ro).
		" ".$text{'edit_stricthint'});

	print &ui_table_row(&hl('edit_start'),
		&ui_select("ts_${i}_start", $k->{'start_action'},
			   [ [ 'start', $text{'edit_startstart'} ],
			     [ 'trap',  $text{'edit_starttrap'} ],
			     [ 'none',  $text{'edit_startnone'} ] ], 1, 0, 0, $ro).
		($isnew ? "" : &inherited_note($t, 'auto')));

	print &ui_table_row(&hl('edit_dpdaction'),
		&ui_select("ts_${i}_dpd", $k->{'dpd_action'},
			   [ [ '', $text{'edit_dpdnone'} ], [ 'clear', 'clear' ],
			     [ 'hold', 'hold' ], [ 'restart', 'restart' ],
			     [ 'trap', 'trap' ] ], 1, 0, 1, $ro).
		($isnew ? "" : &inherited_note($t, 'dpdaction')));

	print &ui_table_row(&hl('edit_mode'),
		&ui_select("ts_${i}_mode", $k->{'mode'} || 'tunnel',
			   [ [ 'tunnel', $text{'edit_modetunnel'} ],
			     [ 'transport', $text{'edit_modetransport'} ],
			     [ 'pass', $text{'edit_modepass'} ],
			     [ 'drop', $text{'edit_modedrop'} ] ], 1, 0, 0, $ro).
		($isnew ? "" : &inherited_note($t, 'type')));

	print &ui_table_row(&hl('edit_childrekey'),
		&ui_opt_textbox("ts_${i}_rekey",
				$i == 0 ? ($k->{'rekey_time'} || $t->{'child_rekey_time'})
					: $k->{'rekey_time'},
				10, $text{'edit_deflt'}, undef, $ro)." ".$text{'edit_timehint'}.
		($isnew ? "" : &inherited_note($t, 'keylife')));
	print &ui_table_row(&hl('edit_childlife'),
		&ui_opt_textbox("ts_${i}_life",
				$i == 0 ? ($k->{'life_time'} || $t->{'child_life_time'})
					: $k->{'life_time'},
				10, $text{'edit_deflt'}, undef, $ro)." ".$text{'edit_timehint'});

	# The name is what swanctl calls the child SA, and what `swanctl --initiate --child`
	# takes. Only worth showing once there is more than one to tell apart.
	if ($multi && (!$isnew || scalar(@kids) > 1)) {
		print &ui_table_row(&hl('edit_netsname'),
			&ui_opt_textbox("ts_${i}_name", $k->{'name'}, 30,
					$text{'edit_netsnameauto'}, undef, $ro).
			" ".$text{'edit_netsnamehint'});
		}

	# Deleting is emptying the selectors, but that is not discoverable, so say it.
	if (!$isnew && $multi && scalar(@kids) > 1 && !$ro) {
		print &ui_table_row($text{'edit_netsdel'},
			&ui_checkbox("ts_${i}_del", 1, $text{'edit_netsdelyes'}, 0));
		}

	print &ui_table_end();
	}
print &ui_tabs_end_tab("tabs", "phase2");

# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "advanced");
# ---------------------------------------------------------------------------
print &ui_table_start($text{'edit_hadvanced'}, undef, 2);

print &ui_table_row(&hl('edit_mobike'),
	&ui_select("mobike", defined($t->{'mobike'}) ? $t->{'mobike'} : '',
		   [ [ '', $text{'edit_deflt'} ], [ 1, $text{'yes'} ],
		     [ 0, $text{'no'} ] ], 1, 0, 0, $ro).&inherited_note($t, 'mobike'));

print &ui_table_row(&hl('edit_encap'),
	&ui_select("encap", defined($t->{'encap'}) ? $t->{'encap'} : '',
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

# hl(key)
# A row label with its per-field ? tooltip appended. The tooltip text lives in
# <key>_help. This is where the form vocabulary now lives -- the field label is the
# module's term, the tooltip names the form row it maps to.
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
