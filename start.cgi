#!/usr/bin/perl
# start.cgi

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'start_err'});
$access{'control'} || &error($text{'ctl_ecannot'});
&check_writable();

my ($ok, $out) = &start_backend();
$ok || &error("<pre>".&html_escape($out)."</pre>");
&webmin_log("start");
&redirect("");
