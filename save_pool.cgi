#!/usr/bin/perl
# save_pool.cgi

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'pool_err'});
$access{'pools'} == 2 || &error($text{'pool_eedit'});
&pools_supported() || &error($text{'pool_ebackend'});
&check_writable();

if ($in{'delete'}) {
	my $p = &get_pool($in{'old'}) || &error($text{'pool_egone'});
	# Deleting a pool a connection still names leaves its clients with no address,
	# and charon will not tell you why. Refuse rather than break it silently.
	my @users = &pool_users($p->{'name'});
	@users && &error(&text('pool_einuse', join(", ", @users)));
	&lock_file($p->{'file'});
	&delete_pool($p);
	&unlock_file($p->{'file'});
	&webmin_log("delete", "pool", $p->{'name'});
	&redirect("list_pools.cgi");
	exit;
	}

my $new = $in{'new'};
my $p = $new ? { 'attrs' => { } } : (&get_pool($in{'old'}) || &error($text{'pool_egone'}));

# Only a new pool submits a name: the editor disables the box once the pool exists, and a
# disabled input is not submitted. For an existing one it comes from the hidden 'old'
# field. Validated either way -- the name is written straight into the config.
my $name = &valid_pool_name($new ? $in{'name'} : $in{'old'});
if ($new || $name ne $in{'old'}) {
	&get_pool($name) && &error(&text('pool_eexists', &html_escape($name)));
	}
$p->{'name'} = $name;

my $err = &validate_pool_addrs($in{'addrs'});
$err && &error($err);
my $addrs = $in{'addrs'};
$addrs =~ s/^\s+|\s+$//g;
$p->{'addrs'} = $addrs;

# Only the named attribute types are editable. Any others the pool already had are left
# exactly as they are -- the form shows them read-only, and clobbering them because the
# UI has no field for them would be the opposite of what this module promises.
foreach my $a (@pool_attr_types) {
	my $v = $in{"attr_$a"};
	$v =~ s/^\s+|\s+$//g;
	if ($v eq '') {
		delete $p->{'attrs'}->{$a};
		next;
		}
	# dns/nbns/server take addresses; the rest are free-form enough not to guess at.
	if ($a =~ /^(dns|nbns|server)$/) {
		foreach my $one (split(/\s*,\s*/, $v)) {
			&check_ipaddress($one) || &check_ip6address($one) ||
				&error(&text('pool_eattraddr', $a, &html_escape($one)));
			}
		}
	elsif ($a =~ /^(subnet|split_include|split_exclude)$/) {
		foreach my $one (split(/\s*,\s*/, $v)) {
			my $e = &validate_subnet($one);
			$e && &error($e);
			}
		}
	$p->{'attrs'}->{$a} = $v;
	}

my $file = $p->{'file'} || &swanctl_addfile();
&lock_file($file);
if ($new) { &create_pool($p); } else { &save_pool($p); }
&unlock_file($file);

&webmin_log($new ? "create" : "modify", "pool", $p->{'name'}, \%in);
&redirect("list_pools.cgi");
