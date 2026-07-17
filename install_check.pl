# install_check.pl

do './remotswan-lib.pl';

# is_installed(mode)
# For mode 1, returns 2 if StrongSwan is installed and has connections configured,
# 1 if installed but not configured, or 0 otherwise.
# For mode 0, returns 1 if installed, 0 if not.
sub is_installed
{
my ($mode) = @_;
my $b = &detect_backend();
return 0 if (!$b);
if ($mode) {
	my %s = &backend_states();
	return 2 if ($s{$b}->{'has_conns'});
	}
return 1;
}

1;
