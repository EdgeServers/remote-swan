#!/usr/bin/perl
# live_panel.cgi
# The refreshable live section of the connections page, as a BARE HTML fragment -- no
# ui_print_header/footer, so the theme wraps it in no chrome. This is what the manual
# Refresh button on list_sas.cgi fetch()es and drops into its #rswan-live div.
#
# Each render records one traffic sample (see live_panel_html), so refreshing the page is
# what advances the throughput charts. There is no auto-refresh anywhere.

require './remotswan-lib.pl';
do './traffic-lib.pl';
&ReadParse();
$access{'tunnels'} || &error($text{'edit_ecannot'});

print "Content-type: text/html; Charset=utf-8\n\n";
print &live_panel_html();
