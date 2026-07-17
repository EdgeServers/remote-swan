#!/usr/bin/perl
# edit_tunnel.cgi
# Editor for one tunnel, new or existing.
#
# The option surface here is large (swanctl alone has dozens of settings per connection),
# so the form is split across tabs rather than crammed into one flat table the way the
# stock ipsec module's edit.cgi is. Road-warrior and site-to-site are the same form: the
# 'kind' radio drives which fields make sense, since they differ by only a handful of
# settings and maintaining two editors would guarantee they drift apart.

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
	     [ 'local',    $text{'edit_tlocal'} ],
	     [ 'remote',   $text{'edit_tremote'} ],
	     [ 'crypto',   $text{'edit_tcrypto'} ],
	     [ 'advanced', $text{'edit_tadvanced'} ] );
print &ui_tabs_start(\@tabs, "tabs", "general", 1);

# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "general");
# ---------------------------------------------------------------------------
print &ui_table_start($text{'edit_hgeneral'}, undef, 2);

print &ui_table_row($text{'edit_name'},
	&ui_textbox("name", $t->{'name'}, 30, $ro || !$new).
	($new ? "" : " <i>".$text{'edit_namefixed'}."</i>"));

# Road-warrior vs site-to-site. This drives the defaults on the Remote tab.
print &ui_table_row($text{'edit_kind'},
	&ui_radio("kind", $t->{'kind'},
		  [ [ 'site', $text{'kind_site'}." - ".$text{'edit_kindsite'} ],
		    [ 'roadwarrior', $text{'kind_roadwarrior'}." - ".
				     $text{'edit_kindrw'} ] ], 0, $ro));

print &ui_table_row($text{'edit_version'},
	&ui_select("version", $t->{'version'},
		   [ [ 0, $text{'edit_verany'} ], [ 2, "IKEv2" ], [ 1, "IKEv1" ] ],
		   1, 0, 0, $ro).&inherited_note($t, 'keyexchange'));

print &ui_table_row($text{'edit_start'},
	&ui_select("start_action", $c->{'start_action'},
		   [ [ 'start', $text{'edit_startstart'} ],
		     [ 'trap',  $text{'edit_starttrap'} ],
		     [ 'none',  $text{'edit_startnone'} ] ], 1, 0, 0, $ro).
	&inherited_note($t, 'auto'));

print &ui_table_row($text{'edit_dpdaction'},
	&ui_select("dpd_action", $c->{'dpd_action'},
		   [ [ '', $text{'edit_dpdnone'} ], [ 'clear', 'clear' ],
		     [ 'hold', 'hold' ], [ 'restart', 'restart' ],
		     [ 'trap', 'trap' ] ], 1, 0, 1, $ro).
	&inherited_note($t, 'dpdaction'));

print &ui_table_row($text{'edit_dpddelay'},
	&ui_opt_textbox("dpd_delay", $t->{'dpd_delay'}, 10, $text{'edit_dpddef'},
			undef, $ro).
	" ".$text{'edit_timehint'}.&inherited_note($t, 'dpddelay'));

print &ui_table_end();
print &ui_tabs_end_tab("tabs", "general");

# ---------------------------------------------------------------------------
# Local / Remote. Same renderer for both -- the two sides are symmetric in both
# backends (left/right in stroke, local/remote in swanctl), and writing this twice
# would guarantee they drift.
# ---------------------------------------------------------------------------
foreach my $side ('local', 'remote') {
	print &ui_tabs_start_tab("tabs", $side);
	my $s = $t->{$side};
	my $p = $side eq 'local' ? 'left' : 'right';
	my $a0 = $s->{'auths'}->[0] || { 'certs' => [], 'cacerts' => [] };
	my $a1 = $s->{'auths'}->[1];

	print &ui_table_start($text{'edit_h'.$side}, undef, 2);

	print &ui_table_row($text{'edit_addr'},
		&ui_textbox($side."_addrs", $s->{'addrs'}, 40, $ro).
		" ".$text{'edit_addrhint'}.&inherited_note($t, $p));

	print &ui_table_row($text{'edit_id'},
		&ui_opt_textbox($side."_id", $a0->{'id'}, 40, $text{'edit_idauto'},
				undef, $ro).
		" ".$text{'edit_idhint'}.&inherited_note($t, $p.'id'));

	print &ui_table_row($text{'edit_ts_'.$side},
		&ui_textbox($side."_ts", join(", ", @{$c->{$side eq 'local' ? 'local_ts'
								       : 'remote_ts'} || []}),
			    50, $ro).
		" ".$text{'edit_tshint'}.&inherited_note($t, $p.'subnet'));

	print &ui_table_hr();

	# Auth round 1
	print &ui_table_row($text{'edit_auth1'},
		&ui_select($side."_auth", $a0->{'auth'}, [ &auth_options() ], 1, 0, 1, $ro).
		&inherited_note($t, $p.'auth'));
	print &ui_table_row($text{'edit_cert'},
		&ui_textbox($side."_cert", join(", ", @{$a0->{'certs'} || []}), 40, $ro).
		" ".$text{'edit_certhint'});
	print &ui_table_row($text{'edit_ca'},
		&ui_textbox($side."_ca", join(", ", @{$a0->{'cacerts'} || []}), 40, $ro));

	# Auth round 2. swanctl allows N rounds; ipsec.conf allows exactly 2 per side
	# (leftauth/leftauth2), so the editor offers 2 and the stroke writer refuses more.
	print &ui_table_row($text{'edit_auth2'},
		&ui_select($side."_auth2", $a1 ? $a1->{'auth'} : '',
			   [ &auth_options() ], 1, 0, 1, $ro).
		" ".$text{'edit_auth2hint'}.&inherited_note($t, $p.'auth2'));

	if ($side eq 'remote') {
		print &ui_table_hr();
		# Road-warrior only: the address pool clients are assigned from.
		print &ui_table_row($text{'edit_pools'},
			&ui_textbox("pools", join(", ", @{$t->{'pools'} || []}), 40, $ro).
			" ".$text{'edit_poolshint'});
		}
	else {
		print &ui_table_row($text{'edit_sourceip'},
			&ui_opt_textbox("local_sourceip", $s->{'sourceip'}, 30,
					$text{'edit_none'}, undef, $ro).
			" ".$text{'edit_sourceiphint'});
		}

	print &ui_table_end();
	print &ui_tabs_end_tab("tabs", $side);
	}

# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "crypto");
# ---------------------------------------------------------------------------
print &ui_table_start($text{'edit_hcrypto'}, undef, 2);

print &ui_table_row($text{'edit_ike'},
	&ui_textbox("proposals", join(", ", @{$t->{'proposals'} || []}), 50, $ro).
	" ".$text{'edit_propshint'}.&inherited_note($t, 'ike'));
print &ui_table_row($text{'edit_ikestrict'},
	&ui_yesno_radio("ike_strict", $t->{'ike_strict'} ? 1 : 0, 1, 0, $ro).
	" ".$text{'edit_stricthint'});

print &ui_table_row($text{'edit_esp'},
	&ui_textbox("esp_proposals", join(", ", @{$c->{'esp_proposals'} || []}), 50, $ro).
	" ".$text{'edit_propshint'}.&inherited_note($t, 'esp'));
print &ui_table_row($text{'edit_espstrict'},
	&ui_yesno_radio("esp_strict", $c->{'strict'} ? 1 : 0, 1, 0, $ro).
	" ".$text{'edit_stricthint'});

print &ui_table_hr();

# Lifetimes. The model holds swanctl semantics: rekey_time is the SOFT rekey point,
# life_time the HARD expiry. On the stroke backend these are converted to/from
# ikelifetime + rekeymargin -- see stroke-backend.pl. The labels say which is which,
# because getting them backwards silently changes rekey behaviour in production.
print &ui_table_row($text{'edit_ikerekey'},
	&ui_opt_textbox("rekey_time", $t->{'rekey_time'}, 10, $text{'edit_deflt'},
			undef, $ro)." ".$text{'edit_timehint'}.
	&inherited_note($t, 'ikelifetime'));
print &ui_table_row($text{'edit_ikelife'},
	&ui_opt_textbox("life_time", $t->{'life_time'}, 10, $text{'edit_deflt'},
			undef, $ro)." ".$text{'edit_timehint'});
print &ui_table_row($text{'edit_childrekey'},
	&ui_opt_textbox("child_rekey_time", $t->{'child_rekey_time'}, 10,
			$text{'edit_deflt'}, undef, $ro)." ".$text{'edit_timehint'}.
	&inherited_note($t, 'keylife'));
print &ui_table_row($text{'edit_childlife'},
	&ui_opt_textbox("child_life_time", $t->{'child_life_time'}, 10,
			$text{'edit_deflt'}, undef, $ro)." ".$text{'edit_timehint'});

print &ui_table_end();
print &ui_tabs_end_tab("tabs", "crypto");

# ---------------------------------------------------------------------------
print &ui_tabs_start_tab("tabs", "advanced");
# ---------------------------------------------------------------------------
print &ui_table_start($text{'edit_hadvanced'}, undef, 2);

print &ui_table_row($text{'edit_mode'},
	&ui_select("mode", $c->{'mode'} || 'tunnel',
		   [ [ 'tunnel', $text{'edit_modetunnel'} ],
		     [ 'transport', $text{'edit_modetransport'} ],
		     [ 'pass', $text{'edit_modepass'} ],
		     [ 'drop', $text{'edit_modedrop'} ] ], 1, 0, 0, $ro).
	&inherited_note($t, 'type'));

print &ui_table_row($text{'edit_mobike'},
	&ui_select("mobike", defined($t->{'mobike'}) ? $t->{'mobike'} : '',
		   [ [ '', $text{'edit_deflt'} ], [ 1, $text{'yes'} ],
		     [ 0, $text{'no'} ] ], 1, 0, 0, $ro).&inherited_note($t, 'mobike'));

print &ui_table_row($text{'edit_encap'},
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
