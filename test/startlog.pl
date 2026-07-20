#!/usr/bin/perl
# test/startlog.pl -- after_start() must report real configuration errors and stay quiet
# about noise.
#
# It reports "the daemon started, but reported errors while loading its configuration",
# which is genuinely valuable -- strongswan validates at load time, so a running service
# does not mean the tunnels loaded. That makes false positives expensive: charon logs a
# failed plugin load for every plugin its build lacks, a dozen on a stock box, on EVERY
# start. Flagging those trained the user to dismiss the banner, and the one time it
# mattered it looked identical to the noise.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, @ipsec_logfiles, @ipsec_logfile_sizes);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
do './remotswan-lib.pl'; die $@ if $@;
{ no warnings 'redefine'; *is_running = sub { 1 }; }

my ($pass, $fail) = (0, 0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if ($c) { $pass++ } else { $fail++; print "  FAIL: $m\n" }
         return $c; }

my $log = "/tmp/rswan-startlog.$$";
# after_start(lines) -- what the banner says when charon logs exactly these lines.
sub after { my (@lines) = @_;
            open(my $f, ">", $log) or die $!;
            print $f map { "$_\n" } @lines;
            close($f);
            @ipsec_logfiles = ($log);
            @ipsec_logfile_sizes = (0);      # read the whole file
            return &after_start(); }

print "== plugin load failures are not configuration errors ==\n";
&ok(!defined(&after(
  "Jul 20 10:11:14 host charon-systemd[1]: plugin 'tpm': failed to load - tpm_plugin_create returned NULL")),
  "a failed TPM plugin does not raise the banner");
&ok(!defined(&after(
  "Jul 20 10:11:14 host charon-systemd[1]: plugin 'rdrand': failed to load - rdrand_plugin_create returned NULL",
  "Jul 20 10:11:14 host charon-systemd[1]: plugin 'curve25519': failed to load - curve25519_plugin_create not found and no plugin file available",
  "Jul 20 10:11:14 host charon-systemd[1]: plugin 'gcrypt': failed to load - gcrypt_plugin_create returned NULL")),
  "nor does a whole stock-install pile of them");

print "\n== real configuration errors still raise it ==\n";
&ok(defined(&after(
  "Jul 20 10:11:14 host charon-systemd[1]: resolving '%defaultroute' failed: Name or service not known")),
  "an unresolvable address is still reported");
&ok(defined(&after(
  "Jul 20 10:11:14 host charon-systemd[1]: invalid value for local_addrs, connection not loaded")),
  "so is a setting charon refuses");
&ok(defined(&after(
  "Jul 20 10:11:14 host swanctl[1]: unable to load config file: syntax error")),
  "so is a config file that will not parse");

print "\n== a real error alongside plugin noise is not masked ==\n";
{
    my $rv = &after(
      "Jul 20 10:11:14 host charon-systemd[1]: plugin 'tpm': failed to load - tpm_plugin_create returned NULL",
      "Jul 20 10:11:15 host charon-systemd[1]: resolving '%defaultroute' failed: Name or service not known",
      "Jul 20 10:11:16 host charon-systemd[1]: plugin 'curl': failed to load - curl_plugin_create returned NULL");
    &ok(defined($rv), "the banner is raised");
    &ok($rv =~ /defaultroute/, "...and names the real error");
    &ok($rv !~ /tpm|curl/, "...without the plugin noise around it");
}
unlink($log);

print "\n== $pass passed, $fail failed ==\n";
exit($fail ? 1 : 0);
