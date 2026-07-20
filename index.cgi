#!/usr/bin/perl
# index.cgi
# Main page. In Phase 1 this renders the backend-detection banner only; the tunnel list,
# control buttons and option icons arrive in later phases.

require './remotswan-lib.pl';

# The module's own version goes in the title. Which remotSwan is running is the first
# thing worth knowing when reporting a problem, and it is otherwise only visible in
# Webmin's module list.
my $ver = &module_version();
&ui_print_header(undef, $text{'index_title'}.($ver ne '' ? " ".&html_escape($ver) : ""),
		 "", "intro", 1, 1, 0,
		 &help_search_link("strongswan", "doc", "google"));

my $backend = &detect_backend();
my %s = &backend_states();
my $conflict = &backend_conflict();
my ($uver, $kver) = &get_strongswan_version();

# ---------------------------------------------------------------------------
# Backend banner. This is deliberately the first thing on the page: on a box where
# both stacks are installed, which one we are managing is the single most important
# fact, and getting it wrong means editing a config nothing reads.
# ---------------------------------------------------------------------------

if (!&module_configured()) {
	# The module's own config was never installed, so every path is undef and
	# detection cannot work. Say that, rather than blaming StrongSwan.
	print &ui_alert_box(&text('banner_noconfig',
				  "<tt>$module_config_directory/config</tt>",
				  "<tt>copyconfig.pl</tt>"), 'danger');
	}
elsif (!$backend) {
	# Neither stack installed.
	print &ui_alert_box(&text('banner_none', "<tt>/etc/webmin/$module_name</tt>"),
			    'warn');
	}
else {
	my $u = $s{$backend}->{'unit'};
	my @bits;
	push(@bits, &text('banner_backend', "<b>".&backend_label($backend)."</b>"));
	push(@bits, &text('banner_conf', "<tt>".&html_escape($s{$backend}->{'conf'})."</tt>"));
	if ($u) {
		push(@bits, &text('banner_unit', "<tt>".&html_escape($u->{'id'})."</tt>",
				  &html_escape($u->{'active'}),
				  &html_escape($u->{'state'})));
		}
	if ($uver) {
		push(@bits, &text('banner_version', &html_escape($uver),
				  $kver ? &html_escape($kver) : $text{'banner_nokern'}));
		}
	if ($config{'backend'} =~ /^(swanctl|stroke)$/) {
		push(@bits, &text('banner_forced', &ui_config_link('banner_forcedlink')));
		}

	my $level = $conflict eq 'error' ? 'danger' :
		    $conflict eq 'warn' || $conflict eq 'both_idle' ? 'warn' : 'info';
	my $msg = join("<br>\n", @bits);

	if ($conflict eq 'error') {
		# Both charons active. They bind the same netlink XFRM sockets and write the
		# same kernel SAD/SPD; neither unit declares Conflicts= so systemd will not
		# stop this. All writes are refused until it is resolved.
		$msg = "<b>".$text{'banner_botherr'}."</b><br>\n".
		       &text('banner_botherr2',
			     "<tt>".&html_escape($s{'swanctl'}->{'unit'}->{'id'})."</tt>",
			     "<tt>".&html_escape($s{'stroke'}->{'unit'}->{'id'})."</tt>").
		       "<br><br>\n".$msg;
		}
	elsif ($conflict eq 'warn') {
		my $other = $s{'swanctl'}->{'active'} ? 'stroke' : 'swanctl';
		my $ou = $s{$other}->{'unit'};
		$msg .= "<br><br>\n".
			&text('banner_bothwarn',
			      "<tt>".&html_escape($ou ? $ou->{'id'} : '?')."</tt>",
			      &backend_label($other));
		if ($access{'control'}) {
			$msg .= " ".&ui_link("fix_conflict.cgi?backend=".&urlize($other),
					     $text{'banner_fix'});
			}
		}
	elsif ($conflict eq 'both_idle') {
		$msg .= "<br><br>\n".$text{'banner_bothidle'};
		}
	print &ui_alert_box($msg, $level);
	}

# ---------------------------------------------------------------------------
# Tunnel list
# ---------------------------------------------------------------------------

if ($backend && $access{'tunnels'}) {
	print &ui_subheading($text{'index_tunnels'});

	my @tunnels = &list_tunnels();
	# Only ask the daemon for live state if it is actually up -- on a stopped daemon
	# this shells out and fails on every page load for nothing.
	my @sas = &is_running() ? &list_sas() : ( );

	if (!@tunnels) {
		print "<p>".$text{'index_notunnels'}."</p>\n";
		}
	else {
		my @rows;
		foreach my $t (@tunnels) {
			my $st = &tunnel_status($t->{'name'}, \@sas);
			my $stlabel =
			   !&is_running()      ? &ui_text_color($text{'st_stopped'}, 'warn') :
			   $st eq 'up'         ? &ui_text_color($text{'st_up'}, 'good') :
			   $st eq 'connecting' ? &ui_text_color($text{'st_connecting'}, 'warn') :
						 &ui_text_color($text{'st_down'}, 'danger');
			if ($t->{'kind'} eq 'default') {
				# conn %default is a defaults holder, not a tunnel. Show it as
				# an italic pseudo-row with no status.
				push(@rows, [
				    { 'type' => 'group',
				      'desc' => "<i>".&html_escape($t->{'name'})." - ".
						$text{'index_defrow'}."</i>" } ]);
				next;
				}
			push(@rows, [
			    "<a href='edit_tunnel.cgi?name=".&urlize($t->{'name'})."'>".
				&html_escape($t->{'name'})."</a>",
			    $text{'kind_'.$t->{'kind'}},
			    &tunnel_summary($t, 'local'),
			    &tunnel_ts($t, 'local_ts'),
			    &tunnel_summary($t, 'remote'),
			    &tunnel_ts($t, 'remote_ts'),
			    &tunnel_auth_label($t),
			    $stlabel ]);
			}
		print &ui_columns_table(
			[ $text{'index_hname'}, $text{'index_hkind'},
			  $text{'index_hlocal'}, $text{'index_hlts'},
			  $text{'index_hremote'}, $text{'index_hrts'},
			  $text{'index_hauth'}, $text{'index_hstatus'} ],
			100, \@rows, undef, 0, undef, $text{'index_notunnels'});
		}

	if ($access{'tunnels'} == 2) {
		print &ui_link("edit_tunnel.cgi?new=1", $text{'index_addtun'}),
		      "&nbsp;&nbsp;\n";
		print &ui_link("import_form.cgi", $text{'import_link'}),"\n";
		# Only worth offering when there is actually something to convert AND
		# somewhere to convert it to.
		if ($backend eq 'stroke' && $s{'swanctl'}->{'installed'} && @tunnels) {
			print "<br>",&ui_link("convert.cgi", $text{'conv_link'}),"\n";
			}
		}
	}

# ---------------------------------------------------------------------------
# Options and service control
# ---------------------------------------------------------------------------

if ($backend) {
	my @icons;
	if ($access{'tunnels'}) {
		push(@icons, [ "list_sas.cgi", $text{'index_sas'}, "images/status.gif" ]);
		}
	if ($access{'secrets'}) {
		push(@icons, [ "list_secrets.cgi", $text{'index_secrets'},
			       "images/secrets.gif" ]);
		}
	if ($access{'certs'}) {
		push(@icons, [ "list_certs.cgi", $text{'index_certs'}, "images/certs.gif" ]);
		}
	# Only offered on swanctl -- ipsec.conf has no pools section to manage.
	if ($access{'pools'} && &pools_supported()) {
		push(@icons, [ "list_pools.cgi", $text{'index_pools'}, "images/pool.gif" ]);
		}
	if ($access{'raw'}) {
		push(@icons, [ "edit_raw.cgi", $text{'index_raw'}, "images/config.gif" ]);
		}
	if (@icons) {
		print &ui_subheading($text{'index_options'});
		print &ui_grid_table([ map { &ui_link($_->[0],
					     &ui_img($_->[2], $_->[1], 32, 32)."<br>".$_->[1]) }
				       @icons ], 4, 100,
				     [ map { "width=25% align=center" } @icons ]);
		}

	my $running = &is_running();
	my @b;
	if ($access{'apply'}) {
		# Non-disruptive: reloads config, established SAs survive.
		push(@b, [ "apply.cgi", $text{'index_apply'}, $text{'index_applydesc'} ])
			if ($running);
		}
	if ($access{'control'}) {
		if ($running) {
			# Disruptive, and labelled as such -- this is NOT apply.
			push(@b, [ "restart.cgi", $text{'index_restart'},
				   $text{'index_restartdesc'} ]);
			push(@b, [ "stop.cgi", $text{'index_stop'}, $text{'index_stopdesc'} ]);
			}
		else {
			push(@b, [ "start.cgi", $text{'index_start'},
				   $text{'index_startdesc'} ]);
			}
		}
	if (@b) {
		print &ui_hr();
		print &ui_buttons_start();
		foreach my $b (@b) {
			print &ui_buttons_row($b->[0], $b->[1], $b->[2]);
			}
		# Start at boot, via the unit we actually discovered by ExecStart.
		if ($access{'control'}) {
			my $bs = &boot_status();
			if ($bs) {
				print &ui_buttons_row("bootup.cgi", $text{'index_boot'},
					$text{'index_bootdesc'}, undef,
					&ui_yesno_radio("boot", $bs == 2 ? 1 : 0));
				}
			}
		print &ui_buttons_end();
		}
	}

&ui_print_footer("/", $text{'index'});
