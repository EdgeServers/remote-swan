#!/usr/bin/perl
# list_pools.cgi
# Address pools handed out to road-warrior clients.

require './remotswan-lib.pl';
&ReadParse();
$access{'pools'} || &error($text{'pool_ecannot'});

&ui_print_header(undef, $text{'pool_title'}, "", "pools", 1, 0, 0,
		 &ui_config_link('sec_conflink'));

my $backend = &detect_backend() || &error($text{'edit_ebackend'});

if (!&pools_supported()) {
	# Not a failure -- ipsec.conf simply has no pools section. Say what to do instead
	# rather than showing an empty list that looks broken.
	print &ui_alert_box($text{'pool_nostroke'}, 'info');
	&ui_print_footer("", $text{'index_return'});
	exit;
	}

my @pools = &list_pools();
if (!@pools) {
	print "<p>",$text{'pool_none'},"</p>\n";
	}
else {
	my @rows;
	foreach my $p (@pools) {
		my @users = &pool_users($p->{'name'});
		my $attrs = join(", ", map { "<tt>".&html_escape($_)."</tt>=".
					     &html_escape($p->{'attrs'}->{$_}) }
				       sort keys %{$p->{'attrs'}});
		push(@rows, [
		    &ui_link("edit_pool.cgi?name=".&urlize($p->{'name'}),
			     &html_escape($p->{'name'})),
		    "<tt>".&html_escape($p->{'addrs'})."</tt>",
		    $attrs || "-",
		    @users ? join(", ", map { &ui_link("edit_tunnel.cgi?name=".&urlize($_),
						       &html_escape($_)) } @users)
			   : "<i>".$text{'pool_unused'}."</i>" ]);
		}
	print &ui_columns_table([ $text{'pool_hname'}, $text{'pool_haddrs'},
				  $text{'pool_hattrs'}, $text{'pool_husers'} ],
				100, \@rows);
	}

print &ui_link("edit_pool.cgi?new=1", $text{'pool_add'}),"\n" if ($access{'pools'} == 2);

&ui_print_footer("", $text{'index_return'});
