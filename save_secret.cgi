#!/usr/bin/perl
# save_secret.cgi

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'sec_err'});
$access{'secrets'} == 2 || &error($text{'sec_eedit'});
&check_writable();

if ($in{'delete'}) {
	my $s = &get_secret($in{'idx'}) || &error($text{'sec_egone'});
	&lock_file($s->{'confile'} || $config{'ipsec_secrets'});
	&delete_secret($s);
	&unlock_file($s->{'confile'} || $config{'ipsec_secrets'});
	# Never log the secret itself, only that one changed.
	&webmin_log("delete", "secret", $s->{'type'});
	&redirect("list_secrets.cgi");
	exit;
	}

my $new = $in{'new'};
my $s = $new ? { } : (&get_secret($in{'idx'}) || &error($text{'sec_egone'}));
$s->{'type'} = $new ? $in{'type'} : $s->{'type'};
grep { $_->[0] eq $s->{'type'} } &secret_types() or &error($text{'sec_etype'});

my @ids = grep { $_ ne '' } split(/[\s,]+/, $in{'ids'});
$s->{'ids'} = \@ids;

my $iskey = $s->{'type'} =~ /^(private|rsa|ecdsa|pkcs8|pkcs12)$/;
if ($iskey) {
	$in{'file'} =~ /\S/ || &error($text{'sec_efile'});
	# The filename is passed to charon, which resolves it inside its own key
	# directory. A path is not meaningful here and '..' would be an escape attempt.
	$in{'file'} =~ m{/} && &error($text{'sec_epath'});
	$s->{'file'} = $in{'file'};
	$s->{'secret'} = $in{'secret'};
	}
else {
	if ($in{'gen'}) {
		$s->{'secret'} = &generate_psk();
		}
	else {
		$in{'secret'} =~ /\S/ || &error($text{'sec_evalue'});
		$s->{'secret'} = $in{'secret'};
		}
	# ipsec.secrets is whitespace-delimited, so a value containing spaces must be
	# quoted or the parser will read only the first word.
	if ($s->{'secret'} =~ /\s/ && $s->{'secret'} !~ /^"/) {
		$s->{'secret'} = '"'.$s->{'secret'}.'"';
		}
	}

my $file = $s->{'confile'} || ($s->{'backend'} eq 'swanctl' ? $config{'swanctl_addfile'}
							    : $config{'ipsec_secrets'});
&lock_file($file);
if ($new) { &create_secret($s); } else { &save_secret($s); }
&unlock_file($file);

# %in carries the plaintext secret. Log only the type and ids -- webmin_log writes to
# /var/webmin/webmin.log, which is not where key material belongs.
&webmin_log($new ? "create" : "modify", "secret", $s->{'type'},
	    { 'ids' => join(" ", @ids) });
&redirect("list_secrets.cgi");
