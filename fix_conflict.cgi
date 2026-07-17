#!/usr/bin/perl
# fix_conflict.cgi
# Stop and disable the stack that is NOT in use.
#
# Both stacks installed is normal -- apt leaves strongswan-starter in place when
# strongswan-swanctl is added. The danger is the idle one being enabled at boot, so a
# reboot silently starts a second charon against the same kernel SAD/SPD. This is the
# "[Disable it]" action offered by the warning banner.

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'fix_err'});
$access{'control'} || &error($text{'ctl_ecannot'});

my %s = &backend_states();
# Never guess which one to kill: only ever touch the backend the user is NOT on.
my $keep = &detect_backend() || &error($text{'edit_ebackend'});
my $other = $keep eq 'swanctl' ? 'stroke' : 'swanctl';
$in{'backend'} eq $other || &error($text{'fix_ebackend'});
$s{$other}->{'installed'} || &error($text{'fix_enotinst'});

&stop_backend($other) if ($s{$other}->{'active'});
&disable_backend_at_boot($other) if ($s{$other}->{'enabled'});
&webmin_log("fixconflict", undef, $other);
&redirect("");
