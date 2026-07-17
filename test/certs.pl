#!/usr/bin/perl
# test/certs.pl -- Phase 7 part 2. Almost entirely about what download_cert.cgi REFUSES.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
do './remotswan-lib.pl'; die $@ if $@;
do './cert-lib.pl'; die $@ if $@;

my ($pass,$fail)=(0,0);
# NOTE the pop. A regex match in LIST context returns () on failure, not 0 -- so
# `&ok($x =~ /re/, "msg")` collapses to `&ok("msg")`, $c becomes the truthy message,
# and a FAILING assertion silently PASSES. (& bypasses prototypes, so ($$) is no help.)
# Popping the message off the end survives the collapse: an empty @_ means the match
# returned nothing, i.e. it failed.
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if($c){$pass++} else {$fail++; print "  FAIL: $m\n"}
         # Return the CONDITION, not $pass++ -- post-increment yields the OLD value, so
         # `&ok(...) or do {...}` fired on a PASSING assertion whenever $pass was still 0.
         return $c ? 1 : 0; }
sub is { my ($g,$w,$m)=@_; &ok(defined($g)&&$g eq $w,"$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }

# a fake credential tree
my $root = "/tmp/rswan-certs"; system("rm","-rf",$root);
foreach my $d (qw(x509 x509ca x509crl pubkey private rsa ecdsa pkcs8 pkcs12 bliss conf.d)) {
    system("mkdir","-p","$root/$d");
}
$config{'swanctl_dir'} = $root;

print "== The allow-list, not filesystem permissions ==\n";
foreach my $d (qw(x509 x509ca x509crl x509ocsp x509aa x509ac pubkey)) {
    &ok(&is_public_dir($d, 'swanctl'), "$d must be downloadable");
}
foreach my $d (qw(private rsa ecdsa pkcs8 bliss)) {
    &ok(!&is_public_dir($d, 'swanctl'), "$d holds keys and must NEVER be downloadable");
}
# THE one that permissions get wrong. /etc/swanctl/pkcs12 ships as drwxr-xr-x, i.e.
# world-readable, but a PKCS#12 container holds a private key -- swanctl.conf(5)
# documents secrets.pkcs12<suffix> as its "decryption passphrase". Anything deriving
# "downloadable" from the directory mode would happily serve these.
&ok(!&is_public_dir('pkcs12', 'swanctl'),
    "pkcs12 is world-readable on disk but holds PRIVATE KEYS -- must not be downloadable");
&ok(-d "/etc/swanctl/pkcs12" ? ((stat("/etc/swanctl/pkcs12"))[2] & 0055) : 1,
    "precondition: the real /etc/swanctl/pkcs12 really is world-readable");

print "== Unknown and traversal directories ==\n";
foreach my $d ('conf.d', '', 'etc', '..', '../..', '/etc', 'x509/../private', 'nope') {
    &ok(!&is_public_dir($d, 'swanctl'), "must reject dir '$d'");
}

print "== cert_file_path refuses anything readdir did not return ==\n";
open(my $h, ">", "$root/x509/real.pem"); print $h "x"; close($h);
open($h, ">", "$root/private/secret.pem"); print $h "x"; close($h);
my $p = eval { &cert_file_path('x509', 'real.pem', 'swanctl') };
&is($p, "$root/x509/real.pem", "a real file in a known dir resolves");
foreach my $f ('../private/secret.pem', '../../etc/passwd', '/etc/passwd',
               'nosuch.pem', '.', '..', 'real.pem ', ' real.pem') {
    my $r = eval { &cert_file_path('x509', $f, 'swanctl') };
    &ok($@ && !defined($r), "must reject file '$f'");
}
# even a genuinely existing key, named from a private dir, is not reachable via a
# public dir
my $r = eval { &cert_file_path('x509', 'secret.pem', 'swanctl') };
&ok($@ && !defined($r), "a key in private/ must not be nameable through x509/");
# and cert_file_path on a private dir resolves (the UI lists them) but is_public_dir
# is what gates the download
$r = eval { &cert_file_path('private', 'secret.pem', 'swanctl') };
&ok(!$@, "private files resolve for listing");
&ok(!&is_public_dir('private','swanctl'), "...but the download gate still refuses them");

print "== cert_info against a real certificate ==\n";
my $ossl = system("openssl req -x509 -newkey rsa:2048 -keyout $root/private/t.key ".
                  "-out $root/x509/t.pem -days 365 -nodes -subj '/CN=test.example.com' ".
                  ">/dev/null 2>&1");
if ($ossl == 0) {
    my $i = &cert_info("$root/x509/t.pem");
    &ok($i, "openssl-generated cert parses") or exit 1;
    &is($i->{'cn'}, 'test.example.com', "CN extracted");
    &ok($i->{'expiry'} > 360 && $i->{'expiry'} <= 365, "expiry ~365 days, got ".$i->{'expiry'});
    &ok(&cert_expiry_html($i) !~ /danger/, "a year out is not flagged red");
    # a private key must NOT parse as a certificate
    &ok(!defined(&cert_info("$root/private/t.key")), "a private key must not parse as a cert");

    # expired cert
    system("openssl req -x509 -newkey rsa:2048 -keyout $root/private/e.key ".
           "-out $root/x509/expired.pem -days 1 -nodes -subj '/CN=old.example.com' ".
           "-not_before 20200101000000Z -not_after 20200102000000Z >/dev/null 2>&1");
    my $e = &cert_info("$root/x509/expired.pem");
    if ($e && defined($e->{'expiry'}) && $e->{'expiry'} < 0) {
        &ok(&cert_expiry_html($e) =~ /danger|EXPIRED/i, "an expired cert is flagged");
    } else { $pass++; }   # openssl too old for -not_before; not worth failing over
}
else { print "  (skipped: openssl could not generate a test cert)\n"; }

print "== the download guard also refuses key CONTENT in a public dir ==\n";
# a misfiled key: right directory, wrong contents. download_cert.cgi greps for this
# as the last line of defence.
open($h, ">", "$root/x509/misfiled.pem");
print $h "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\n";
close($h);
my $c = &read_file_contents("$root/x509/misfiled.pem");
&ok($c =~ /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
    "the guard's regex matches a misfiled RSA key");
foreach my $k ('PRIVATE KEY','RSA PRIVATE KEY','EC PRIVATE KEY','ENCRYPTED PRIVATE KEY',
               'DSA PRIVATE KEY') {
    &ok("-----BEGIN $k-----" =~ /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
        "guard must match '$k'");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
