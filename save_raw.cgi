#!/usr/bin/perl
# save_raw.cgi

require './remotswan-lib.pl';
&ReadParse();
&error_setup($text{'raw_err'});
$access{'raw'} || &error($text{'raw_ecannot'});
&check_writable();

my $f = &raw_file_by_key($in{'file'});
my $data = $in{'data'};
$data =~ s/\r\n/\n/g;

# Parse before writing. A config file that does not parse is one charon will refuse to
# load, and the failure would show up later as a tunnel that silently does not exist --
# far from the textarea that caused it.
my $tmp = &transname();
&open_lock_tempfile(my $th, ">$tmp");
&print_tempfile($th, $data);
&close_tempfile($th);
my $err = &check_raw_syntax($f, $tmp);
unlink($tmp);
$err && &error($err);

&lock_file($f->{'path'});
my $lref = &read_file_lines($f->{'path'});
@$lref = split(/\n/, $data, -1);
pop(@$lref) if (@$lref && $lref->[$#$lref] eq '');
&flush_file_lines($f->{'path'});
&unlock_file($f->{'path'});
# Writing the file with the process umask would leave ipsec.secrets world-readable.
&secure_secrets_file($f->{'path'}) if ($f->{'secret'});

&webmin_log("raw", undef, $f->{'path'});
if ($in{'apply'} && $access{'apply'}) {
	my $aerr = &apply_config();
	&error(&text('save_eapply', $aerr)) if ($aerr);
	}
&redirect("edit_raw.cgi?file=".&urlize($f->{'key'}));
