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

if (!$backend) {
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
# Phase 1 diagnostic dump. Replaced by the tunnel list in Phase 2.
# ---------------------------------------------------------------------------

print &ui_subheading($text{'index_detect'});

my @rows;
foreach my $b ('swanctl', 'stroke') {
	my $u = $s{$b}->{'unit'};
	push(@rows, [ &backend_label($b),
		      $s{$b}->{'installed'} ? $text{'yes'} : $text{'no'},
		      $u ? "<tt>".&html_escape($u->{'id'})."</tt>" : $text{'index_nounit'},
		      $u ? &html_escape($u->{'active'}) : "-",
		      $u ? &html_escape($u->{'state'}) : "-",
		      $s{$b}->{'has_conns'} ? $text{'yes'} : $text{'no'},
		      $backend eq $b ? "<b>".$text{'yes'}."</b>" : $text{'no'} ]);
	}
print &ui_columns_table([ $text{'index_hbackend'}, $text{'index_hinst'},
			  $text{'index_hunit'}, $text{'index_hactive'},
			  $text{'index_hboot'}, $text{'index_hconns'},
			  $text{'index_hsel'} ],
			100, \@rows);

&ui_print_footer("/", $text{'index'});
