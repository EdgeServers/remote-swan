#!/usr/bin/perl
# save_tunnel.cgi
# Validates and saves one tunnel, or deletes it.
#
# Lifecycle follows the standard Webmin shape (as in ipsec/save.cgi):
#   ReadParse -> error_setup -> validate -> lock_file -> mutate -> unlock_file
#            -> webmin_log -> redirect

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'save_err'});

$access{'tunnels'} == 2 || &error($text{'edit_ecannot'});

# Refuse every write while two charons are active. They bind the same kernel XFRM sockets
# and write the same SAD/SPD; neither unit declares Conflicts=, so systemd will not stop
# this. Editing config in that state cannot produce a predictable result.
&check_writable();

my $backend = &detect_backend() || &error($text{'edit_ebackend'});

# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------
if ($in{'delete'}) {
	my $t = &get_tunnel($in{'old'}) || &error($text{'edit_egone'});
	&lock_file($t->{'file'});
	&delete_tunnel($t);
	&unlock_file($t->{'file'});
	&webmin_log("delete", "tunnel", $t->{'name'});
	&maybe_apply();
	&redirect("");
	exit;
	}

# ---------------------------------------------------------------------------
# Validate
# ---------------------------------------------------------------------------
my $new = $in{'new'};
my $t;
if ($new) {
	$t = { 'backend' => $backend, 'inherited' => { }, 'unknown' => { },
	       'children' => [ { } ], 'local' => { }, 'remote' => { } };
	}
else {
	# Re-read from disk rather than trusting the form: the raw parse tree carries the
	# line offsets the splice-based writer needs, and the file may have changed since
	# the form was rendered.
	$t = &get_tunnel($in{'old'}) || &error($text{'edit_egone'});
	}

# Name. Also the command-injection guard: this value reaches `ipsec auto --up <name>` and
# `swanctl --initiate --child <name>`. Constrain it at the door.
$in{'name'} =~ /^[A-Za-z0-9][A-Za-z0-9_.\-]*$/ || &error($text{'save_ename'});
$in{'name'} eq '%default' && &error($text{'save_edefault'});
if ($new || $in{'name'} ne $in{'old'}) {
	&get_tunnel($in{'name'}) && &error(&text('save_eexists', $in{'name'}));
	}
$t->{'name'} = $in{'name'};

$in{'kind'} =~ /^(site|roadwarrior)$/ || &error($text{'save_ekind'});
$t->{'kind'} = $in{'kind'};
$t->{'version'} = $in{'version'};

my $c = $t->{'children'}->[0] ||= { };
$c->{'name'} ||= $in{'name'};

# Endpoints
foreach my $side ('local', 'remote') {
	my $a = $in{$side.'_addrs'};
	$a =~ s/^\s+|\s+$//g;
	if ($side eq 'local' && $a eq '') {
		&error($text{'save_elocaladdr'});
		}
	if ($side eq 'remote' && $a eq '' && $in{'kind'} eq 'site') {
		# A site-to-site tunnel with no remote address has nothing to talk to.
		# A road-warrior one legitimately means "%any".
		&error($text{'save_eremoteaddr'});
		}
	my $err = &validate_endpoint($a);
	$err && &error($err);
	$t->{$side}->{'addrs'} = $a eq '' ? '%any' : $a;
	}

# Traffic selectors
foreach my $side ('local', 'remote') {
	my @ts = &split_list($in{$side.'_ts'});
	foreach my $s (@ts) {
		my $err = &validate_subnet($s);
		$err && &error($err);
		}
	$c->{$side eq 'local' ? 'local_ts' : 'remote_ts'} = \@ts;
	}

# Auth rounds. Order matters: round 1 then round 2, matching leftauth/leftauth2 and
# swanctl's local-1/local-2.
foreach my $side ('local', 'remote') {
	my @auths;
	foreach my $n ('', '2') {
		my $m = $in{$side.'_auth'.$n};
		next if (!defined($m) || $m eq '');
		push(@auths, {
			'auth' => $m,
			'id' => $n eq '' && !$in{$side.'_id_def'}
				  ? $in{$side.'_id'} : undef,
			'certs' => $n eq '' ? [ &split_list($in{$side.'_cert'}) ] : [ ],
			'cacerts' => $n eq '' ? [ &split_list($in{$side.'_ca'}) ] : [ ],
			'eap_id' => undef });
		}
	@auths || &error(&text('save_enoauth', $text{'edit_h'.$side}));
	$t->{$side}->{'auths'} = \@auths;
	}
$t->{'local'}->{'sourceip'} = $in{'local_sourceip_def'} ? undef : $in{'local_sourceip'};
$t->{'pools'} = [ &split_list($in{'pools'}) ];

# Crypto
$t->{'proposals'} = [ &split_list($in{'proposals'}) ];
$t->{'ike_strict'} = $in{'ike_strict'};
$c->{'esp_proposals'} = [ &split_list($in{'esp_proposals'}) ];
$c->{'strict'} = $in{'esp_strict'};
$c->{'mode'} = $in{'mode'};
$c->{'start_action'} = $in{'start_action'};
$c->{'dpd_action'} = $in{'dpd_action'};

# Durations. Validate the format here so a typo becomes an error message rather than a
# charon config-load failure the user has to go read the log for.
foreach my $f ('dpd_delay', 'rekey_time', 'life_time',
	       'child_rekey_time', 'child_life_time') {
	if ($in{$f.'_def'}) {
		$t->{$f} = undef;
		next;
		}
	my $v = $in{$f};
	$v =~ s/^\s+|\s+$//g;
	if ($v ne '' && !defined(&parse_duration($v))) {
		&error(&text('save_etime', &html_escape($v)));
		}
	$t->{$f} = $v eq '' ? undef : $v;
	}
# A soft rekey at or after the hard expiry means the SA can never rekey -- it just dies.
foreach my $p ([ 'rekey_time', 'life_time', 'save_eikerekey' ],
	       [ 'child_rekey_time', 'child_life_time', 'save_echildrekey' ]) {
	my ($rk, $lf, $msg) = @$p;
	next if (!defined($t->{$rk}) || !defined($t->{$lf}));
	&error($text{$msg}) if (&parse_duration($t->{$rk}) >= &parse_duration($t->{$lf}));
	}

$t->{'dpd_timeout'} = $t->{'dpd_timeout'};
$t->{'mobike'} = $in{'mobike'} eq '' ? undef : $in{'mobike'};
$t->{'encap'} = $in{'encap'} eq '' ? undef : $in{'encap'};
$c->{'dpd_action'} = $in{'dpd_action'};

# ---------------------------------------------------------------------------
# Save
# ---------------------------------------------------------------------------
# For a new tunnel this is the file it will land in. Go through swanctl_addfile() rather
# than reading the setting directly, so an addfile outside /etc/swanctl -- which charon
# would silently never load, thanks to AppArmor -- is refused here rather than discovered
# later as a tunnel that saved fine and does nothing.
my $file = $t->{'file'} ||
	   ($backend eq 'swanctl' ? &swanctl_addfile() : $config{'ipsec_conf'});
&lock_file($file);
if ($new) {
	&create_tunnel($t);
	}
else {
	&save_tunnel($t);
	}
&unlock_file($file);

&webmin_log($new ? "create" : "modify", "tunnel", $t->{'name'}, \%in);
&maybe_apply();
&redirect("");

# maybe_apply()
# Applies the configuration if the user asked for it. This is the non-disruptive reload
# (swanctl --load-all / ipsec reload), never a daemon restart.
sub maybe_apply
{
return if (!$in{'apply'} || !$access{'apply'});
my $err = &apply_config();
&error(&text('save_eapply', $err)) if ($err);
}
