#!/usr/bin/perl
# test/conflict.pl -- every reachable combination of the two stacks.
#
# The plan called for asserting detect_backend/backend_conflict at each state, but that
# would mean installing and starting daemons for each. backend_conflict() takes an
# injected states hashref so the whole matrix is testable directly.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
do './service-lib.pl'; die $@ if $@;

my ($pass,$fail)=(0,0);
sub st { my ($i,$a,$e)=@_; return { 'installed'=>$i, 'active'=>$a, 'enabled'=>$e }; }
sub check {
    my ($want, $desc, $sw, $sk) = @_;
    my $got = &backend_conflict({ 'swanctl'=>$sw, 'stroke'=>$sk });
    if ($got eq $want) { $pass++ }
    else { $fail++; print "  FAIL: $desc\n        want '$want' got '$got'\n" }
}

print "== Only one stack installed: never a conflict ==\n";
check('none', "stroke only, running",        st(0,0,0), st(1,1,1));
check('none', "swanctl only, running",       st(1,1,1), st(0,0,0));
check('none', "neither installed",           st(0,0,0), st(0,0,0));

print "== Both installed -- which is NORMAL after apt-get install strongswan-swanctl ==\n";
# apt leaves strongswan-starter in place, so "both installed" is the ordinary state on
# any upgraded box. Reporting it as a problem would be crying wolf.
check('none', "both installed, swanctl running, starter DISABLED (the good end state)",
      st(1,1,1), st(1,0,0));
check('none', "both installed, stroke running, swanctl disabled",
      st(1,0,0), st(1,1,1));
check('none', "both installed, neither running, only one enabled",
      st(1,0,1), st(1,0,0));
check('none', "both installed, neither running, neither enabled",
      st(1,0,0), st(1,0,0));

print "== The genuinely dangerous states ==\n";
# A reboot silently turns a working box into a broken one.
check('warn', "swanctl running, starter idle but ENABLED at boot",
      st(1,1,1), st(1,0,1));
check('warn', "stroke running, swanctl idle but ENABLED at boot",
      st(1,0,1), st(1,1,1));
# Two charons, same kernel SAD/SPD, no Conflicts= in either unit.
check('error', "BOTH ACTIVE",                st(1,1,1), st(1,1,1));
check('error', "both active, neither enabled (started by hand)",
      st(1,1,0), st(1,1,0));
# Both would come up at boot.
check('both_idle', "neither running, BOTH enabled at boot",
      st(1,0,1), st(1,0,1));

print "== Regression: the false warning this test was written for ==\n";
# Real state of this box after `systemctl disable --now strongswan-starter`:
# starter inactive+disabled, swanctl active+enabled. The old logic counted only
# 'active' and reported 'warn', telling the user the starter "is still configured to
# start at boot and will conflict" -- which was simply untrue.
check('none', "the box's actual post-cleanup state must be quiet",
      st(1,1,1), st(1,0,0));

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
