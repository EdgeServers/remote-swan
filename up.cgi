#!/usr/bin/perl
# up.cgi
# Bring one tunnel up, streaming the daemon's output as it goes.

require './remotswan-lib.pl';
&ReadParse();
$access{'up'} || &error($text{'up_ecannot'});

my $backend = &detect_backend() || &error($text{'edit_ebackend'});
my $name = &valid_tunnel_name($in{'name'});

# ui_print_unbuffered_header sets $| and $theme_no_table itself, so the manual
# "$| = 1; $theme_no_table++;" dance in ipsec/up.cgi:7-8 is not needed.
&ui_print_unbuffered_header(&html_escape($name), $text{'up_title'}, "");

my $cmd = $backend eq 'swanctl'
	    ? "$config{'swanctl_cmd'} --initiate --child ".quotemeta($name)
	    : "$config{'ipsec_cmd'} auto --up ".quotemeta($name);
print "<b>",&text('up_cmd', "<tt>".&html_escape($cmd)."</tt>"),"</b>\n";
print "<pre>";
&foreign_require("proc", "proc-lib.pl");
&proc::safe_process_exec_logged($cmd, 0, 0, STDOUT, undef, 1);
print "</pre>\n";
&webmin_log("up", "tunnel", $name) if (!$?);

&ui_print_footer("", $text{'index_return'});
