#!/usr/bin/perl
# bootup.cgi
# Enable or disable the current backend's unit at boot.

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'boot_err'});
$access{'control'} || &error($text{'ctl_ecannot'});

my $st = &boot_status();
if ($in{'boot'} && $st != 2) {
	&enable_backend_at_boot();
	&webmin_log("boot");
	}
elsif (!$in{'boot'} && $st == 2) {
	&disable_backend_at_boot();
	&webmin_log("unboot");
	}
&redirect("");
