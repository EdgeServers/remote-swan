#!/usr/bin/perl
# test/raw.pl -- the raw editor's file allow-list and syntax gate.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
&read_file("./defaultacl", \%access);
do './remotswan-lib.pl'; die $@ if $@;

my ($pass,$fail)=(0,0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if($c){$pass++} else {$fail++; print "  FAIL: $m\n"}
         # Return the CONDITION, not $pass++ -- post-increment yields the OLD value, so
         # `&ok(...) or do {...}` fired on a PASSING assertion whenever $pass was still 0.
         return $c ? 1 : 0; }
my $fx="/tmp/rswan-raw"; system("rm","-rf",$fx); mkdir($fx);

$config{'backend'} = 'stroke';
$config{'ipsec_conf'} = "$fx/ipsec.conf";
$config{'ipsec_secrets'} = "$fx/ipsec.secrets";
$config{'strongswan_conf'} = "$fx/strongswan.conf";
foreach my $f ('ipsec.conf','ipsec.secrets','strongswan.conf') {
    open(my $h,">","$fx/$f"); print $h "\n"; close($h);
}

print "== the file list is an ALLOW-LIST ==\n";
$access{'secrets'} = 2; $access{'raw'} = 1;
my @f = &raw_files();
&ok(scalar(@f) == 3, "three files on stroke, got ".scalar(@f));
&ok((grep { $_->{'key'} eq 'ipsec_conf' } @f), "ipsec.conf offered");
&ok((grep { $_->{'key'} eq 'ipsec_secrets' && $_->{'secret'} } @f),
    "ipsec.secrets offered, marked secret");

print "== nothing from the request reaches the filesystem ==\n";
foreach my $k ('/etc/passwd', '../../etc/shadow', 'ipsec_conf/../../etc/passwd',
               '', 'nosuchkey', '/etc/webmin/miniserv.conf') {
    my $r = eval { &raw_file_by_key($k) };
    &ok(($@ && !defined($r)) ? 1 : 0, "must refuse key '$k'");
}
my $good = eval { &raw_file_by_key('ipsec_conf') };
&ok($good && $good->{'path'} eq "$fx/ipsec.conf", "a real key resolves to its own path");

print "== secrets files need the secrets right, not just raw ==\n";
$access{'secrets'} = 0;
my $r = eval { &raw_file_by_key('ipsec_secrets') };
&ok(($@ && !defined($r)) ? 1 : 0,
    "ipsec.secrets must be refused when the user cannot view secrets");
$r = eval { &raw_file_by_key('ipsec_conf') };
&ok(!$@, "...but ipsec.conf is still editable");
$access{'secrets'} = 2;

print "== syntax gate: ipsec.conf ==\n";
sub chk { my ($body)=@_; my $p="$fx/t.conf"; open(my $h,">",$p); print $h $body; close($h);
          delete $WebminCore::FLC{$p};
          return &check_raw_syntax({ 'key'=>'ipsec_conf' }, $p); }
&ok(!defined(&chk("config setup\n\nconn a\n\tleft=1.1.1.1\n")), "a valid file passes");
&ok(!defined(&chk("# just a comment\n\n")), "comments only is valid");
&ok(!defined(&chk("conn a\n\tleft=1.1.1.1\t# trailing comment\n")), "trailing comment ok");
&ok(defined(&chk("left=1.1.1.1\n")),
    "a directive before any section must be refused -- nothing would read it");
&ok(defined(&chk("conn a\n\tleft=1.1.1.1\nrubbish here\n")), "a junk line is refused");

print "== syntax gate: brace balance (swanctl) ==\n";
$config{'backend'} = 'swanctl';
$config{'swanctl_conf'} = "$fx/swanctl.conf";
$config{'swanctl_dir'} = $fx;
sub chks { my ($body)=@_; my $p="$fx/t2.conf"; open(my $h,">",$p); print $h $body; close($h);
           delete $WebminCore::FLC{$p};
           return &check_raw_syntax({ 'key'=>'swanctl_conf' }, $p); }
&ok(!defined(&chks("connections {\n\ta {\n\t\tversion = 2\n\t}\n}\n")), "balanced passes");
&ok(defined(&chks("connections {\n\ta {\n\t\tversion = 2\n")),
    "a truncated file must be refused -- StrongSwan would read it as cut short");
&ok(defined(&chks("connections {\n\ta {\n\t\tversion = 2\n\t}\n}\n}\n")),
    "an extra closing brace is refused");

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
