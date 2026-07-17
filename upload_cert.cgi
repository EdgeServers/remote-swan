#!/usr/bin/perl
# upload_cert.cgi

require './remotswan-lib.pl';
do './cert-lib.pl';
&ReadParse();
&error_setup($text{'certs_err'});
$access{'certs'} == 2 || &error($text{'certs_eedit'});
&check_writable();

my $backend = &detect_backend() || &error($text{'edit_ebackend'});
my $dir = $in{'dir'};
$cert_public_dirs{$backend}->{$dir} || $cert_private_dirs{$backend}->{$dir}
	|| &error($text{'certs_edir'});
# Uploading INTO a private-key directory needs the secrets right, not just the certs one.
if ($cert_private_dirs{$backend}->{$dir}) {
	$access{'secrets'} == 2 || &error($text{'certs_eprivup'});
	}

my $name = $in{'file_filename'};
$name =~ s/^.*[\/\\]//;                       # browsers may send a full client path
$name =~ /^[A-Za-z0-9][A-Za-z0-9_.\-]*$/ || &error($text{'certs_ename'});
$in{'file'} =~ /\S/ || &error($text{'certs_eempty'});

my $path = &cert_root($backend)."/".$dir."/".$name;
-e $path && &error(&text('certs_eexists', &html_escape($name)));

&lock_file($path);
&open_lock_tempfile(my $fh, ">$path");
&print_tempfile($fh, $in{'file'});
&close_tempfile($fh);
# A private key arriving here must not land at the umask default.
if ($cert_private_dirs{$backend}->{$dir}) {
	&set_ownership_permissions(0, 0, 0600, $path);
	}
else {
	&set_ownership_permissions(0, 0, 0644, $path);
	}
&unlock_file($path);

&webmin_log("upload", "cert", $dir."/".$name);
&redirect("list_certs.cgi");
