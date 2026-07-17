#!/usr/bin/perl
# import_form.cgi
# Paste or upload a tunnel configuration fragment.

require './remotswan-lib.pl';
&ReadParse();
$access{'tunnels'} == 2 || &error($text{'edit_ecannot'});

my $backend = &detect_backend() || &error($text{'edit_ebackend'});
&ui_print_header(undef, $text{'import_title'}, "", "import");

print &ui_alert_box(&text('import_intro',
			  $backend eq 'swanctl' ? "<tt>connections { ... }</tt>"
						: "<tt>conn name ...</tt>"), 'info');

print &ui_form_start("import.cgi", "form-data");
print &ui_table_start($text{'import_header'}, undef, 2);
print &ui_table_row($text{'import_paste'}, &ui_textarea("data", undef, 12, 80), 2);
print &ui_table_row($text{'import_upload'}, &ui_upload("upload", 40));
print &ui_table_end();
print &ui_form_end([ [ undef, $text{'import_button'} ] ]);

&ui_print_footer("", $text{'index_return'});
