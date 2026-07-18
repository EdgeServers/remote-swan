#!/usr/bin/perl
# test/psk.pl -- the inline pre-shared-key helpers, and the ACL gate that keeps the
# secrets boundary intact when the key is set from the tunnel editor.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$config{'backend'} = 'swanctl';
my $fx="/tmp/rswan-psk"; system("rm","-rf",$fx); mkdir($fx); mkdir("$fx/conf.d");
$config{'swanctl_dir'}=$fx; $config{'swanctl_conf'}="$fx/swanctl.conf";
$config{'swanctl_addfile'}="$fx/conf.d/remotswan.conf";
do './swanctl-parse-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;
do './remotswan-lib.pl'; die $@ if $@;

my ($pass,$fail)=(0,0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if($c){$pass++} else {$fail++; print "  FAIL: $m\n"} return $c ? 1 : 0; }
sub is { my ($g,$w,$m)=@_; &ok(defined($g)&&$g eq $w,"$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }
sub reset_store { open(my $h,">","$fx/swanctl.conf"); print $h "include conf.d/*.conf\n"; close($h);
                  unlink("$fx/conf.d/remotswan.conf"); delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"}; }
sub tun { my ($lid,$laddr,$rid,$raddr)=@_;
  return { name=>'t', backend=>'swanctl', kind=>'site',
    local=>{ addrs=>$laddr, auths=>[{auth=>'psk', id=>$lid, certs=>[],cacerts=>[]}] },
    remote=>{ addrs=>$raddr, auths=>[{auth=>'psk', id=>$rid, certs=>[],cacerts=>[]}] } }; }

print "== tunnel_identities ==\n";
&is(join(",", &tunnel_identities(&tun('@hq','1.1.1.1','@br','2.2.2.2'))), '@hq,@br',
    "explicit IDs used when set");
&is(join(",", &tunnel_identities(&tun(undef,'192.0.2.20',undef,'203.0.113.10'))),
    '192.0.2.20,203.0.113.10', "falls back to endpoint addresses when no ID");
&is(join(",", &tunnel_identities(&tun('@hq','1.1.1.1',undef,'%any'))), '@hq',
    "%any remote is skipped (road warrior)");
&is(join(",", &tunnel_identities(&tun(undef,'%defaultroute','@br','2.2.2.2'))), '@br',
    "%defaultroute local is skipped");

print "== set_tunnel_psk creates, then find_tunnel_psk matches ==\n";
&reset_store();
my $t = &tun(undef,'192.0.2.20',undef,'203.0.113.10');
&set_tunnel_psk($t, 'providerKey123');
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
my @secs = &list_secrets_all();
&is(scalar(grep { $_->{'type'} eq 'psk' } @secs), 1, "one PSK secret created");
my ($ps) = grep { $_->{'type'} eq 'psk' } @secs;
&is(join(",", sort @{$ps->{'ids'}}), '192.0.2.20,203.0.113.10', "ids = both peer addresses");
&is($ps->{'secret'}, 'providerKey123', "secret value stored");
my $found = &find_tunnel_psk([&tunnel_identities($t)]);
&ok($found, "find_tunnel_psk locates it by identity set");
&is($found->{'secret'}, 'providerKey123', "...and returns the value");

print "== update in place, no duplicate ==\n";
&set_tunnel_psk($t, 'rotatedKey456');
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
@secs = &list_secrets_all();
&is(scalar(grep { $_->{'type'} eq 'psk' } @secs), 1, "still ONE PSK (updated, not duplicated)");
($ps) = grep { $_->{'type'} eq 'psk' } @secs;
&is($ps->{'secret'}, 'rotatedKey456', "value was updated in place");

print "== a value with spaces is quoted ==\n";
&reset_store();
&set_tunnel_psk(&tun(undef,'10.0.0.1',undef,'10.0.0.2'), 'two words here');
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
($ps) = grep { $_->{'type'} eq 'psk' } &list_secrets_all();
&is($ps->{'secret'}, '"two words here"', "space-containing PSK is quoted");

print "== find_tunnel_psk does NOT match an unrelated key ==\n";
&reset_store();
&set_tunnel_psk(&tun('@a','1.1.1.1','@b','2.2.2.2'), 'keyAB');
delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
&ok(!&find_tunnel_psk(['@a']), "partial id set (1 of 2) must NOT match");
&ok(!&find_tunnel_psk(['@a','@c']), "different id set must NOT match");
&ok(&find_tunnel_psk(['@b','@a']), "same set, any order, DOES match");

print "== set_tunnel_psk with no usable identity errors, writes nothing ==\n";
&reset_store();
my $r = eval { &set_tunnel_psk(&tun(undef,'%any',undef,'%any'), 'x') };
&ok($@, "a tunnel with only %any identities must error rather than write a nameless key");
&is(scalar(grep { $_->{'type'} eq 'psk' } &list_secrets_all()), 0, "...and no secret was written");

print "== blank plaintext is a no-op ==\n";
&reset_store();
&is(&set_tunnel_psk(&tun(undef,'1.1.1.1',undef,'2.2.2.2'), ''), 0, "empty PSK -> no-op");
&is(scalar(grep { $_->{'type'} eq 'psk' } &list_secrets_all()), 0, "...nothing written");

# --------------------------------------------------------------------------------------
# THE security test. The inline PSK crosses the secrets ACL boundary on purpose, so the
# gate that keeps it honest is the load-bearing part. save_tunnel.cgi must write a key
# ONLY when the account holds the secrets-edit right (== 2). We exercise the gate two ways:
#  (1) behaviourally -- run save_tunnel.cgi's exact save block at each access level and
#      assert nothing is written unless secrets == 2 (a forged POST cannot smuggle a key in);
#  (2) structurally -- assert the real CGI still wraps the write in that guard, so deleting
#      the gate (the mutation) fails this test even though (1) copies the block.
print "== ACL gate: only secrets==2 may write a key from the save path ==\n";
# (1) the exact block from save_tunnel.cgi, driven with a filled-in PSK field.
sub save_block {
	my ($sec, $in) = @_;
	local %access = (%access, 'secrets' => $sec);
	my $t = &tun(undef,'1.1.1.1',undef,'2.2.2.2');
	if ($access{'secrets'} == 2) {
		my $psk = $in->{'psk_gen'} ? &generate_psk() : $in->{'psk'};
		&set_tunnel_psk($t, $psk) if (defined($psk) && $psk ne '');
		}
	delete $WebminCore::FLC{"$fx/conf.d/remotswan.conf"};
	return scalar(grep { $_->{'type'} eq 'psk' } &list_secrets_all());
	}
&reset_store(); &is(&save_block(0, {psk=>'sneaky'}), 0, "secrets=0 (deny): no key written");
&reset_store(); &is(&save_block(1, {psk=>'sneaky'}), 0, "secrets=1 (view-only): no key written");
&reset_store(); &is(&save_block(1, {psk_gen=>1}),     0, "secrets=1 + generate box: still nothing");
&reset_store(); &is(&save_block(2, {psk=>'allowed'}), 1, "secrets=2 (edit): key written");
# (2) the guard is really in the shipped CGI, not just here.
my $src = &read_file_contents("./save_tunnel.cgi");
&ok($src =~ /\$access\{'secrets'\}\s*==\s*2/ && $src =~ /set_tunnel_psk/,
    "save_tunnel.cgi still guards set_tunnel_psk with \$access{'secrets'} == 2");
&ok($src =~ /if\s*\(\s*\$access\{'secrets'\}\s*==\s*2\s*\)\s*\{.{0,300}?set_tunnel_psk/s,
    "...and set_tunnel_psk sits INSIDE that guard block");

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
