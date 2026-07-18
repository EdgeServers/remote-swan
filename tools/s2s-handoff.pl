#!/usr/bin/perl
# tools/s2s-handoff.pl [output-dir]
#
# Generate a two-sided site-to-site PSK handoff bundle from a VPN request form:
#   <out>/strongswan-side/conf.d/<name>.conf   the remotSwan/StrongSwan end, produced by the
#                                              module's OWN writers (create_swanctl_tunnel),
#                                              so it is identical to what the UI would save.
#   <out>/fortigate-side/fortigate-mirror.txt  the mirror-image FortiOS CLI for a FortiGate
#                                              peer (route-based, IKEv2), selectors flipped.
#   <out>/README.md                            install + troubleshooting for whoever runs it.
#
# The pre-shared key is never written -- both files carry a placeholder, because the key
# should travel separately from the topology.
#
# Edit the %form block below to match the request form, then:
#   cd <module dir> && perl tools/s2s-handoff.pl /tmp/mytunnel
#
# The defaults use RFC 5737 documentation addresses so an unmodified run produces a safe,
# shareable example -- never put real customer addresses in this file; keep those in the
# output bundle, which stays outside the repo.

use strict;
use warnings;
use lib "./test/lib";

# --------------------------------------------------------------------------- the form
# Everything a S2S VPN form provides. One tunnel; one child per remote subnet (the layout a
# FortiGate policy-based peer expects -- a separate phase2 per subnet pair).
my %form = (
	name         => 'example-s2s',
	local_addr   => '192.0.2.1',        # our public peer IP (this StrongSwan gateway)
	remote_addr  => '198.51.100.1',     # the FortiGate's public peer IP
	local_nets   => [ '10.10.10.0/24' ],   # our encryption domain
	# Their subnets, one child SA each. An entry is a bare CIDR, or an [ CIDR, label ] pair
	# where the label names the child/phase2 SA (handy for UAT vs PROD).
	remote_nets  => [ [ '10.20.20.0/24', 'example-s2s-uat'  ],
			  [ '10.20.21.0/24', 'example-s2s-prod' ] ],
	ike_proposal => 'aes256-sha512-ecp521',   # Phase 1: enc-integrity-dhgroup
	esp_proposal => 'aes256-sha512',          # Phase 2: enc-integrity (no group => no PFS)
	ike_life     => '86400s',
	esp_life     => '3600s',
	fgt_dhgrp    => '21',               # FortiOS DH group number matching the IKE proposal
	fgt_pfs      => 'disable',          # 'disable' <=> no group in esp_proposal above
);

my $OUT = $ARGV[0] || '/tmp/s2s-example';

# Optional external params file (ARGV[1]) overrides %form. Keep real customer addresses in a
# private file OUTSIDE the repo -- never edit them into this script. The file must end in a
# key/value list, e.g.:  ( name => 'acme', local_addr => '192.0.2.7', remote_nets => [ ... ] )
if (my $pf = $ARGV[1]) {
	my @kv = do $pf;
	die "cannot load params file $pf: $@" if $@;
	die "cannot read params file $pf: $!" if (!@kv && $!);
	%form = (%form, @kv);
}

# Normalise remote subnets into [cidr, child-label] pairs. Each entry may be a bare CIDR or
# an [cidr, label] pair; a missing label falls back to <name>-<n> (or <name> for one subnet).
# The label becomes the child/phase2 SA name, so `swanctl --list-sas` reads meaningfully.
my @remote;
{ my $n = 0;
  for my $e (@{$form{'remote_nets'}}) {
	$n++;
	my ($cidr, $label) = ref($e) eq 'ARRAY' ? @$e : ($e, undef);
	$label = @{$form{'remote_nets'}} > 1 ? "$form{'name'}-$n" : $form{'name'}
		if (!defined($label) || $label eq '');
	push @remote, [ $cidr, $label ];
  }
}

# --------------------------------------------------------------------------- StrongSwan side
# Drive the module's real writers, exactly as test/demo-gen.pl does.
our (%config, %text);
require WebminCore; WebminCore->import();
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
system("rm", "-rf", $OUT);
system("mkdir", "-p", "$OUT/strongswan-side/conf.d", "$OUT/fortigate-side") == 0
	or die "mkdir $OUT: $?\n";

my $addfile = "$OUT/strongswan-side/conf.d/$form{'name'}.conf";
$config{'backend'}         = 'swanctl';
$config{'swanctl_dir'}     = "$OUT/strongswan-side";
$config{'swanctl_conf'}    = "$OUT/strongswan-side/swanctl.conf";
$config{'swanctl_addfile'} = $addfile;
do './remotswan-lib.pl';   die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;

my @children = map {
	{ name => $_->[1],
	  local_ts => [ @{$form{'local_nets'}} ], remote_ts => [ $_->[0] ], mode => 'tunnel',
	  esp_proposals => [ $form{'esp_proposal'} ], strict => 1,
	  start_action => 'start', rekey_time => $form{'esp_life'} }
	} @remote;

my $t = {
	name => $form{'name'}, backend => 'swanctl', kind => 'site', version => 2,
	local  => { addrs => $form{'local_addr'},
		    auths => [ { auth => 'psk', certs => [], cacerts => [] } ] },
	remote => { addrs => $form{'remote_addr'},
		    auths => [ { auth => 'psk', certs => [], cacerts => [] } ] },
	proposals => [ $form{'ike_proposal'} ], ike_strict => 1,
	rekey_time => $form{'ike_life'},
	children => \@children,
	pools => [ ], vips => [ ], inherited => { }, unknown => { },
	};
&create_swanctl_tunnel($t);
&create_swanctl_secret({ type => 'psk',
			 ids => [ $form{'local_addr'}, $form{'remote_addr'} ],
			 secret => '__PASTE_PROVIDER_PSK_HERE__' });
chmod 0600, $addfile;

# --------------------------------------------------------------------------- FortiGate side
# Mirror image: on the FortiGate, src = its own (our remote) subnets, dst = our local subnets.
sub cidr_fgt {
	my ($cidr) = @_;                       # "10.20.20.0/24" -> "10.20.20.0 255.255.255.0"
	my ($ip, $len) = split(m!/!, $cidr);
	$len = 32 if (!defined($len) || $len eq '');
	my $m = $len == 0 ? 0 : (0xffffffff << (32 - $len)) & 0xffffffff;
	return "$ip ".join('.', ($m>>24)&255, ($m>>16)&255, ($m>>8)&255, $m&255);
}
my $our_dst = cidr_fgt($form{'local_nets'}->[0]);   # single local domain in this template

my ($p2, $addr, @members) = ('', '');
foreach my $r (@remote) {
	my ($rn, $cn) = @$r;
	my $src = cidr_fgt($rn);
	$p2 .= <<"P2";
    edit "$cn"
        set phase1name "$form{'name'}"
        set proposal $form{'esp_proposal'}
        set pfs $form{'fgt_pfs'}
        set keylifeseconds @{[ $form{'esp_life'} =~ /(\d+)/ ? $1 : $form{'esp_life'} ]}
        set src-subnet $src
        set dst-subnet $our_dst
        set auto-negotiate enable
    next
P2
	$addr .= "    edit \"$cn-net\"\n        set subnet $src\n    next\n";
	push(@members, "\"$cn-net\"");
}
my $ike_life_num = $form{'ike_life'} =~ /(\d+)/ ? $1 : $form{'ike_life'};

open(my $fh, ">", "$OUT/fortigate-side/fortigate-mirror.txt") or die $!;
print $fh <<"FGT";
! FortiGate mirror for the '$form{'name'}' site-to-site tunnel (route-based, IKEv2).
! their local (FortiGate)  = $form{'remote_addr'}
! their remote (StrongSwan) = $form{'local_addr'}
! Replace <WAN_INTERFACE>, <LAN_INTERFACE> and <PSK> before pasting.

config vpn ipsec phase1-interface
    edit "$form{'name'}"
        set interface "<WAN_INTERFACE>"
        set ike-version 2
        set keylife $ike_life_num
        set proposal $form{'esp_proposal'}
        set dhgrp $form{'fgt_dhgrp'}
        set remote-gw $form{'local_addr'}
        set psksecret <PSK>
        set peertype any
        set net-device disable
        set nattraversal enable
        set dpd on-idle
    next
end

config vpn ipsec phase2-interface
${p2}end

config firewall address
$addr    edit "$form{'name'}-remote-net"
        set subnet $our_dst
    next
end

config firewall addrgrp
    edit "$form{'name'}-local-grp"
        set member @{[ join(' ', @members) ]}
    next
end

config router static
    edit 0
        set dst $our_dst
        set device "$form{'name'}"
    next
end

config firewall policy
    edit 0
        set name "$form{'name'}-out"
        set srcintf "<LAN_INTERFACE>"
        set dstintf "$form{'name'}"
        set srcaddr "$form{'name'}-local-grp"
        set dstaddr "$form{'name'}-remote-net"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 0
        set name "$form{'name'}-in"
        set srcintf "$form{'name'}"
        set dstintf "<LAN_INTERFACE>"
        set srcaddr "$form{'name'}-remote-net"
        set dstaddr "$form{'name'}-local-grp"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
FGT
close($fh);

# --------------------------------------------------------------------------- README
open($fh, ">", "$OUT/README.md") or die $!;
print $fh <<"MD";
# $form{'name'} -- site-to-site IPsec VPN handoff

IKEv2 PSK tunnel. Crypto: Phase 1 `$form{'ike_proposal'}` \@ $form{'ike_life'};
Phase 2 `$form{'esp_proposal'}`\@ $form{'esp_life'} (PFS $form{'fgt_pfs'}). One child SA per
remote subnet.

| | StrongSwan side | FortiGate side |
|---|---|---|
| Public peer | $form{'local_addr'} | $form{'remote_addr'} |
| Local subnets | @{[ join(', ', @{$form{'local_nets'}}) ]} | @{[ join(', ', map { $_->[0] } @remote) ]} |

## Files
- `strongswan-side/conf.d/$form{'name'}.conf` -- copy to `/etc/swanctl/conf.d/`, `chmod 600`,
  insert the PSK, `swanctl --load-all`.
- `fortigate-side/fortigate-mirror.txt` -- fill the `<...>` placeholders, paste into the CLI.

## Pre-shared key
Not included. Both files carry a placeholder; put the same key on both ends, delivered
separately from this bundle.

## If a child does not come up
- Selector direction: on the FortiGate `src` is the FortiGate subnet, `dst` is the
  StrongSwan subnet -- the reverse of the StrongSwan side. That is correct.
- The IKE DH group must be enabled on both ends.
- One child failing while others succeed -> only that selector pair is mismatched.
MD
close($fh);

print "wrote handoff bundle to $OUT\n";
print "  strongswan-side/conf.d/$form{'name'}.conf\n";
print "  fortigate-side/fortigate-mirror.txt\n";
print "  README.md\n";
