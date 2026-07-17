# remotswan-lib.pl
# Common functions for managing StrongSwan IPsec (swanctl/vici and ipsec.conf/stroke).
#
# Design note -- the canonical connection model is a VIEW FOR THE UI, never the source of
# truth. Each backend keeps its own native parse tree with line/eline/file offsets and
# writes by splicing those lines in place. We never regenerate a config file from the
# model. That is what preserves comments, includes, ordering and every directive we do
# not model. (The stock 'ipsec' module regenerates and alphabetically re-sorts each conn
# body -- see ipsec-lib.pl:112 conn_lines() -- which silently strips comments on save.)

BEGIN { push(@INC, ".."); };
use WebminCore;
&init_config();

do 'service-lib.pl';

# detect_backend()
# Returns 'swanctl', 'stroke' or undef.
#
# Never detect on config-file presence alone: /etc/ipsec.conf exists on a fresh Ubuntu box
# containing only "config setup", and installing the swanctl stack leaves it in place. What
# is actually RUNNING is the only reliable signal, so it is checked first.
sub detect_backend
{
return $config{'backend'} if ($config{'backend'} =~ /^(swanctl|stroke)$/);
return $detect_backend_cache if (defined($detect_backend_cache));
my %s = &backend_states();

# 1. A daemon is actually running -> that is the truth, whatever the files say
return $detect_backend_cache = 'swanctl' if ($s{'swanctl'}->{'active'});
return $detect_backend_cache = 'stroke'  if ($s{'stroke'}->{'active'});

# 2. Nothing running: prefer whichever has real (non-comment) config
return $detect_backend_cache = 'swanctl' if ($s{'swanctl'}->{'installed'} &&
					     $s{'swanctl'}->{'has_conns'});
return $detect_backend_cache = 'stroke'  if ($s{'stroke'}->{'installed'} &&
					     $s{'stroke'}->{'has_conns'});

# 3. Installed but unconfigured: prefer the modern stack
return $detect_backend_cache = 'swanctl' if ($s{'swanctl'}->{'installed'});
return $detect_backend_cache = 'stroke'  if ($s{'stroke'}->{'installed'});

return $detect_backend_cache = undef;
}

# backend_label(backend)
# Human-readable name for a backend.
sub backend_label
{
my ($b) = @_;
return $b eq 'swanctl' ? $text{'backend_swanctl'} :
       $b eq 'stroke' ? $text{'backend_stroke'} : $text{'backend_none'};
}

# get_strongswan_version()
# Returns (userland_version, kernel_version) or an empty list.
#
# Do NOT reuse the stock module's regex (ipsec-lib.pl:287):
#   /(FreeS\/WAN|Openswan|StrongSWAN|Libreswan)\s+([^ \n\(]+)/i
# Against the real 5.9.5 output "Linux strongSwan U5.9.5/K6.8.0-124-generic" it captures
# the version as "U5.9.5/K6.8.0-124-generic" -- userland and kernel glued together.
sub get_strongswan_version
{
return @get_strongswan_version_cache if (@get_strongswan_version_cache);
my $cmd = &has_command($config{'ipsec_cmd'}) ? $config{'ipsec_cmd'} :
	  &has_command($config{'swanctl_cmd'}) ? $config{'swanctl_cmd'} : undef;
$cmd || return ( );
my $out = &backquote_command("$cmd --version 2>&1");
if ($out =~ m{strongSwan\s+U([\d.]+(?:[a-z]+\d*)?)/K(\S+)}i) {
	@get_strongswan_version_cache = ( $1, $2 );
	}
elsif ($out =~ m{strongSwan\s+([\d.]+(?:[a-z]+\d*)?)}i) {
	# swanctl --version and some builds print no kernel part
	@get_strongswan_version_cache = ( $1, undef );
	}
return @get_strongswan_version_cache;
}

1;
