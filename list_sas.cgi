#!/usr/bin/perl
# list_sas.cgi
# Live security associations, as the daemon currently sees them.

require './remotswan-lib.pl';
&ReadParse();
$access{'tunnels'} || &error($text{'edit_ecannot'});

# Auto-refresh, because this page is only interesting while something is changing.
my $refresh = $in{'norefresh'} ? undef : 10;
&ui_print_header(undef, $text{'sas_title'}, "", "list_sas", 1, 0, 0, undef,
		 undef, undef,
		 $refresh ? "<meta http-equiv=refresh content=$refresh>" : undef);

if (!&is_running()) {
	print &ui_alert_box($text{'sas_stopped'}, 'warn');
	}
else {
	my @sas = &list_sas();
	if (!@sas) {
		print &ui_alert_box($text{'sas_none'}, 'info');
		}
	else {
		my @rows;
		foreach my $s (@sas) {
			my $st = $s->{'state'} =~ /ESTABLISHED|INSTALLED/ ? 'good' :
				 $s->{'state'} =~ /CONNECTING|REKEY/ ? 'warn' : 'danger';
			push(@rows, [
			    ($s->{'child'} ? "&nbsp;&nbsp;&nbsp;&#8627; " : "").
				"<a href='edit_tunnel.cgi?name=".&urlize($s->{'conn'})."'>".
				&html_escape($s->{'conn'})."</a>",
			    $s->{'child'} ? $text{'sas_child'} : $text{'sas_ike'},
			    &ui_text_color(&html_escape($s->{'state'}), $st),
			    "<small>".&html_escape($s->{'info'})."</small>" ]);
			}
		print &ui_columns_table([ $text{'sas_hconn'}, $text{'sas_htype'},
					  $text{'sas_hstate'}, $text{'sas_hinfo'} ],
					100, \@rows);
		}
	}

print "<p>",&ui_link($refresh ? "list_sas.cgi?norefresh=1" : "list_sas.cgi",
		     $refresh ? $text{'sas_norefresh'} : $text{'sas_refresh'}),"\n";

&ui_print_footer("", $text{'index_return'});
