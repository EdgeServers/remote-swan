# cert-lib.pl
# Discovery and introspection of X.509 credentials for both backends.
#
# SECURITY: what may be served over HTTP is decided by an explicit ALLOW-LIST of
# directories, never by inspecting a path from %in and never by trusting filesystem
# permissions.
#
# Filesystem permissions look like they would work, and do not. On a stock install:
#
#     drwx------  /etc/swanctl/private     private keys      (mode says private)
#     drwx------  /etc/swanctl/rsa         private keys      (mode says private)
#     drwxr-xr-x  /etc/swanctl/x509        certificates      (mode says public)
#     drwxr-xr-x  /etc/swanctl/pkcs12      PKCS#12 CONTAINERS -- these hold PRIVATE KEYS,
#                                          and the directory is world-readable
#
# swanctl.conf(5) documents secrets.pkcs12<suffix> as "PKCS#12 decryption passphrase for
# a container in the pkcs12 folder" -- i.e. the folder holds encrypted key material, at
# 0755. So "is this directory 0700?" is the wrong question. The list below is the answer.

# Directories whose contents are PUBLIC and may be downloaded.
%cert_public_dirs = (
	'swanctl' => { 'x509'     => 'certs_dcert',
		       'x509ca'   => 'certs_dca',
		       'x509crl'  => 'certs_dcrl',
		       'x509ocsp' => 'certs_docsp',
		       'x509aa'   => 'certs_daa',
		       'x509ac'   => 'certs_dac',
		       'pubkey'   => 'certs_dpub' },
	'stroke'  => { 'certs'     => 'certs_dcert',
		       'cacerts'   => 'certs_dca',
		       'crls'      => 'certs_dcrl',
		       'ocspcerts' => 'certs_docsp',
		       'aacerts'   => 'certs_daa',
		       'acerts'    => 'certs_dac',
		       'reqs'      => 'certs_dreq' },
	);

# Directories holding PRIVATE key material. Listed so the UI can show that a key exists,
# and NEVER served. pkcs12 is here despite being world-readable on disk.
%cert_private_dirs = (
	'swanctl' => { 'private' => 'certs_dpriv', 'rsa' => 'certs_drsa',
		       'ecdsa' => 'certs_decdsa', 'pkcs8' => 'certs_dpkcs8',
		       'pkcs12' => 'certs_dpkcs12', 'bliss' => 'certs_dbliss' },
	'stroke'  => { 'private' => 'certs_dpriv' },
	);

# cert_root([backend])
sub cert_root
{
my ($b) = @_;
$b ||= &detect_backend();
return $b eq 'swanctl' ? $config{'swanctl_dir'} : $config{'ipsec_d'};
}

# list_cert_dirs([backend])
# ( [ dirname, label, is_private ], ... )
sub list_cert_dirs
{
my ($b) = @_;
$b ||= &detect_backend();
my @rv;
foreach my $d (sort keys %{$cert_public_dirs{$b}}) {
	push(@rv, [ $d, $text{$cert_public_dirs{$b}->{$d}}, 0 ]);
	}
foreach my $d (sort keys %{$cert_private_dirs{$b}}) {
	push(@rv, [ $d, $text{$cert_private_dirs{$b}->{$d}}, 1 ]);
	}
return @rv;
}

# is_public_dir(dir, [backend])
# The download guard. Membership of the allow-list is the ONLY thing that grants access.
sub is_public_dir
{
my ($dir, $b) = @_;
$b ||= &detect_backend();
return $cert_public_dirs{$b}->{$dir} ? 1 : 0;
}

# cert_file_path(dir, file, [backend])
# Resolves a credential to an absolute path, or errors.
#
# Both components come from %in. Rather than sanitise them -- which invites arguments
# about whether some encoding slips through -- the directory must be a member of a known
# hash, and the filename must match something readdir() actually returned. Nothing that
# did not come off the filesystem can be named.
sub cert_file_path
{
my ($dir, $file, $b) = @_;
$b ||= &detect_backend();
$cert_public_dirs{$b}->{$dir} || $cert_private_dirs{$b}->{$dir}
	|| &error($text{'certs_edir'});
defined($file) && $file ne '' || &error($text{'certs_efile'});

# Assign the grep to a list FIRST, then test it.
#
# Written as `grep { ... } @known || &error(...)`, Perl swallows `@known || &error(...)`
# as grep's LIST argument: @known is evaluated in boolean context, &error is never
# reached, and this function happily returned a path built from raw user input --
# ?dir=x509&file=../private/hqKey.pem resolved straight to the private key. The
# content check in download_cert.cgi is meant to be the last line of defence, not the
# only one.
my @known = &list_cert_files($dir, $b);
my @match = grep { $_->{'file'} eq $file } @known;
@match || &error($text{'certs_efile'});

# Return the path readdir() gave us, not one assembled from $file, so there is no
# string from the request in the result at all.
return $match[0]->{'path'};
}

# list_cert_files(dir, [backend])
# ( { 'file' => 'moonCert.pem', 'path' => '..', 'size' => n }, ... )
sub list_cert_files
{
my ($dir, $b) = @_;
$b ||= &detect_backend();
my $path = &cert_root($b)."/".$dir;
my @rv;
opendir(my $dh, $path) || return ( );
foreach my $f (sort readdir($dh)) {
	next if ($f =~ /^\./);
	my $full = "$path/$f";
	next if (!-f $full);
	my @st = stat($full);
	push(@rv, { 'file' => $f, 'path' => $full, 'size' => $st[7], 'dir' => $dir });
	}
closedir($dh);
return @rv;
}

# cert_info(path)
# Parses a certificate with openssl. Returns undef if it is not one (e.g. a key).
#
# `pki --print` would be the native tool, but it lives in strongswan-pki, which is NOT
# pulled in by strongswan or strongswan-swanctl -- verified: not installed on a box with
# the full swanctl stack. openssl is always there, so it is the default and pki is not
# required.
sub cert_info
{
my ($path) = @_;
return $cert_info_cache{$path} if (exists($cert_info_cache{$path}));
my $out = &backquote_command("openssl x509 -in ".quotemeta($path).
			     " -noout -subject -issuer -dates -fingerprint ".
			     "-serial 2>/dev/null");
if ($?) {
	# Might be DER rather than PEM.
	$out = &backquote_command("openssl x509 -inform DER -in ".quotemeta($path).
				  " -noout -subject -issuer -dates -fingerprint ".
				  "-serial 2>/dev/null");
	return $cert_info_cache{$path} = undef if ($?);
	}
my %i;
foreach my $l (split(/\r?\n/, $out)) {
	$i{'subject'} = $1 if ($l =~ /^subject=\s*(.*)$/);
	$i{'issuer'} = $1 if ($l =~ /^issuer=\s*(.*)$/);
	$i{'notbefore'} = $1 if ($l =~ /^notBefore=(.*)$/);
	$i{'notafter'} = $1 if ($l =~ /^notAfter=(.*)$/);
	$i{'fingerprint'} = $1 if ($l =~ /^[\w-]+ Fingerprint=(.*)$/);
	$i{'serial'} = $1 if ($l =~ /^serial=(.*)$/);
	}
return $cert_info_cache{$path} = undef if (!$i{'subject'});
$i{'cn'} = $i{'subject'} =~ /CN\s*=\s*([^,\/]+)/ ? $1 : $i{'subject'};
$i{'expiry'} = &cert_expiry_days($i{'notafter'});
return $cert_info_cache{$path} = \%i;
}

# cert_expiry_days(notAfter)
# Days until expiry -- negative if already expired -- or undef if unparsable.
sub cert_expiry_days
{
my ($s) = @_;
return undef if (!$s);
my $end = &backquote_command("date -d ".quotemeta($s)." +%s 2>/dev/null");
chomp($end);
return undef if ($? || $end !~ /^\d+$/);
return int(($end - time()) / 86400);
}

# cert_expiry_html(&info)
# The expiry, coloured. An expired or nearly-expired certificate is the single most common
# cause of a tunnel that "just stopped working", so it should be obvious at a glance.
sub cert_expiry_html
{
my ($i) = @_;
return "-" if (!$i || !defined($i->{'expiry'}));
my $d = $i->{'expiry'};
return &ui_text_color(&text('certs_expired', -$d), 'danger') if ($d < 0);
return &ui_text_color(&text('certs_expiring', $d), 'danger') if ($d < 30);
return &ui_text_color(&text('certs_days', $d), 'warn') if ($d < 90);
return &text('certs_days', $d);
}

1;
