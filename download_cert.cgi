#!/usr/bin/perl
# download_cert.cgi
# Serve a PUBLIC credential.
#
# The whole point of this file is what it refuses. Both parameters come straight from the
# URL, so:
#   * the directory must be a member of %cert_public_dirs -- a private-key directory is
#     rejected even though the caller may read it on disk;
#   * the filename must match something readdir() returned in that directory, so nothing
#     that is not really there can be named;
#   * the resolved path is never built from user text.
# There is no code path here that can serve /etc/swanctl/private/*, whatever is asked for.

require './remotswan-lib.pl';
do './cert-lib.pl';
&ReadParse();
$access{'certs'} || &error($text{'certs_ecannot'});

my $backend = &detect_backend() || &error($text{'edit_ebackend'});
&is_public_dir($in{'dir'}, $backend) || &error($text{'certs_eprivate'});
my $path = &cert_file_path($in{'dir'}, $in{'file'}, $backend);

# Refuse anything that parses as a private key, wherever it was found. A key in x509/ is
# a misfiled key, not a certificate, and this is the last line before it goes over the
# wire.
my $head = &read_file_contents($path);
if ($head =~ /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/) {
	&error($text{'certs_eprivfile'});
	}

my @st = stat($path);
print "Content-type: application/x-x509-ca-cert\n";
print "Content-length: $st[7]\n";
print "Content-Disposition: attachment; filename=\"".&html_escape($in{'file'})."\"\n";
print "\n";
print $head;
