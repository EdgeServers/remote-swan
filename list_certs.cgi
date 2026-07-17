#!/usr/bin/perl
# list_certs.cgi
# X.509 credentials, grouped by the directory StrongSwan reads them from.

require './remotswan-lib.pl';
do './cert-lib.pl';
&ReadParse();
$access{'certs'} || &error($text{'certs_ecannot'});

my $backend = &detect_backend() || &error($text{'edit_ebackend'});
&ui_print_header(undef, $text{'certs_title'}, "", "certs", 1, 0, 0,
		 &ui_config_link('sec_conflink'));

print &ui_alert_box(&text('certs_intro', "<tt>".&html_escape(&cert_root())."</tt>"), 'info');

my $any = 0;
foreach my $d (&list_cert_dirs($backend)) {
	my ($dir, $label, $private) = @$d;
	my @files = &list_cert_files($dir, $backend);
	next if (!@files);
	$any++;
	print &ui_subheading($label." <small><tt>".&html_escape($dir)."/</tt></small>");
	my @rows;
	foreach my $f (@files) {
		my $i = $private ? undef : &cert_info($f->{'path'});
		my @cells;
		push(@cells, "<tt>".&html_escape($f->{'file'})."</tt>");
		if ($private) {
			# Private key material is listed so the admin knows it is there,
			# and nothing more. No contents, no download link.
			push(@cells, "<i>".$text{'certs_privkey'}."</i>", "-", "-");
			}
		elsif (!$i) {
			push(@cells, "<i>".$text{'certs_notcert'}."</i>", "-",
			     &ui_link("download_cert.cgi?dir=".&urlize($dir).
				      "&file=".&urlize($f->{'file'}), $text{'certs_dl'}));
			}
		else {
			push(@cells, &html_escape($i->{'cn'}),
			     &cert_expiry_html($i),
			     &ui_link("download_cert.cgi?dir=".&urlize($dir).
				      "&file=".&urlize($f->{'file'}), $text{'certs_dl'}));
			}
		push(@rows, \@cells);
		}
	print &ui_columns_table([ $text{'certs_hfile'}, $text{'certs_hsubject'},
				  $text{'certs_hexpiry'}, "" ], 100, \@rows);
	}
print "<p>",$text{'certs_none'},"</p>\n" if (!$any);

if ($access{'certs'} == 2) {
	print &ui_hr();
	print &ui_form_start("upload_cert.cgi", "form-data");
	print &ui_table_start($text{'certs_upload'}, undef, 2);
	my @dirs = map { [ $_->[0], $_->[1] ] }
		       grep { !$_->[2] || $access{'secrets'} == 2 }
		       &list_cert_dirs($backend);
	print &ui_table_row($text{'certs_updir'}, &ui_select("dir", undef, \@dirs));
	print &ui_table_row($text{'certs_upfile'}, &ui_upload("file", 40));
	print &ui_table_end();
	print &ui_form_end([ [ undef, $text{'certs_upbutton'} ] ]);
	}

&ui_print_footer("", $text{'index_return'});
