#!/usr/bin/perl
# restart.cgi
# Fully restart the daemon. This DROPS every established SA -- unlike apply.cgi, which
# reloads config non-disruptively. The button is labelled to say so.

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'restart_err'});
$access{'control'} || &error($text{'ctl_ecannot'});
&check_writable();

my ($ok, $out) = &restart_backend();
$ok || &error("<pre>".&html_escape($out)."</pre>");
&webmin_log("restart");
&redirect("");
