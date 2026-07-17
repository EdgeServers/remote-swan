#!/usr/bin/perl
# index.cgi
# Main page. In Phase 1 this renders the backend-detection banner only; the tunnel list,
# control buttons and option icons arrive in later phases.

require './remotswan-lib.pl';

&ui_print_header(undef, $text{'index_title'}, "", "intro", 1, 1, 0,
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
	}

&ui_print_footer("/", $text{'index'});
