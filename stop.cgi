#!/usr/bin/perl
# stop.cgi

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'stop_err'});
$access{'control'} || &error($text{'ctl_ecannot'});

my ($ok, $out) = &stop_backend();
$ok || &error("<pre>".&html_escape($out)."</pre>");
&webmin_log("stop");
&redirect("");
