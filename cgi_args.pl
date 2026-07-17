# cgi_args.pl
# Lets Webmin's search index deep-link into this module's pages.

do './remotswan-lib.pl';

sub cgi_args
{
my ($cgi) = @_;
if ($cgi eq 'edit_tunnel.cgi') {
	my @t = grep { $_->{'kind'} ne 'default' } &list_tunnels();
	return @t ? 'name='.&urlize($t[0]->{'name'}) : 'new=1';
	}
elsif ($cgi eq 'edit_secret.cgi') {
	my @s = &list_secrets_all();
	return @s ? 'idx='.&urlize($s[0]->{'idx'}) : 'new=1&type=psk';
	}
elsif ($cgi =~ /^(list_secrets|list_certs|list_sas)\.cgi$/) {
	return '';
	}
return undef;
}

1;
