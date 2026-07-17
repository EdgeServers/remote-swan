# backup_config.pl
# Webmin's configuration backup integration.

do './remotswan-lib.pl';
# %cert_public_dirs / %cert_private_dirs live here. Loaded unconditionally: they are used
# on every path through backup_config_files(), not just the backup_private one.
do './cert-lib.pl';

# backup_config_files()
# The files to include in a backup of this module.
#
# Private keys are NOT included by default. A Webmin backup is a tarball that gets
# emailed, dropped on an FTP server, or copied to a laptop; putting every IPsec private
# key in it by default turns a routine backup into a key-exfiltration channel. The
# secrets FILES are included -- a config backup without them restores to a VPN that
# cannot authenticate, which is its own trap -- but the key DIRECTORIES are gated behind
# an explicit setting.
sub backup_config_files
{
my @rv;
my $b = &detect_backend() || return ( );
if ($b eq 'swanctl') {
	push(@rv, $config{'swanctl_conf'});
	push(@rv, $config{'swanctl_dir'}."/conf.d");
	push(@rv, map { $config{'swanctl_dir'}."/".$_ }
		      sort keys %{$cert_public_dirs{'swanctl'}});
	}
else {
	push(@rv, $config{'ipsec_conf'}, $config{'ipsec_secrets'});
	push(@rv, map { $config{'ipsec_d'}."/".$_ }
		      sort keys %{$cert_public_dirs{'stroke'}});
	}
push(@rv, $config{'strongswan_conf'});
if ($config{'backup_private'}) {
	my $root = &cert_root($b);
	push(@rv, map { $root."/".$_ } sort keys %{$cert_private_dirs{$b}});
	}
return grep { -e $_ } @rv;
}

# pre_backup(&files)
sub pre_backup { return undef; }

# post_backup(&files)
sub post_backup { return undef; }

# pre_restore(&files)
sub pre_restore { return undef; }

# post_restore(&files)
# Reload so a restored configuration is actually in effect, rather than sitting on disk
# waiting for someone to notice.
sub post_restore
{
foreach my $f (&backup_config_files()) {
	&secure_secrets_file($f) if ($f =~ /secrets/);
	}
my $err = &apply_config();
return $err;
}

1;
