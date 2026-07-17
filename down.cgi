#!/usr/bin/perl
# down.cgi
# Take one tunnel down, streaming the daemon's output.

require './remotswan-lib.pl';
&ReadParse();
$access{'up'} || &error($text{'up_ecannot'});

my $backend = &detect_backend() || &error($text{'edit_ebackend'});
my $name = &valid_tunnel_name($in{'name'});

&ui_print_unbuffered_header(&html_escape($name), $text{'down_title'}, "");

# swanctl separates the IKE SA from its children: --terminate --ike tears down the whole
# connection, which is what "take this tunnel down" means to a user.
my $cmd = $backend eq 'swanctl'
	    ? "$config{'swanctl_cmd'} --terminate --ike ".quotemeta($name)
	    : "$config{'ipsec_cmd'} auto --down ".quotemeta($name);
print "<b>",&text('up_cmd', "<tt>".&html_escape($cmd)."</tt>"),"</b>\n";
print "<pre>";
&foreign_require("proc", "proc-lib.pl");
&proc::safe_process_exec_logged($cmd, 0, 0, STDOUT, undef, 1);
print "</pre>\n";
&webmin_log("down", "tunnel", $name) if (!$?);

&ui_print_footer("", $text{'index_return'});
