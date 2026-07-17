#!/usr/bin/perl
# apply.cgi
# Load the current configuration into the running daemon.
#
# This is a RELOAD, not a restart: `swanctl --load-all` and `ipsec reload` both apply
# config changes without tearing down established SAs. The stock module labels its button
# "Apply Configuration" and then calls /etc/init.d/ipsec restart (ipsec/index.cgi:118),
# dropping every tunnel on the box -- which is a surprising thing for "apply" to do.

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'apply_err'});
$access{'apply'} || &error($text{'ctl_ecannot'});
&check_writable();

my $err = &apply_config();
&error($err) if ($err);
&webmin_log("apply");
&redirect("");
