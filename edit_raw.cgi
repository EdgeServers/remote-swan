#!/usr/bin/perl
# edit_raw.cgi
# Direct editor for the StrongSwan configuration files.
#
# Off by default (defaultacl raw=0). It exists because this module deliberately does not
# model every StrongSwan option, and someone who needs one of the others should not have
# to leave Webmin to set it -- but it hands a root-owned config file to a textarea, so it
# is opt-in per user.

require './remotswan-lib.pl';
&ReadParse();
$access{'raw'} || &error($text{'raw_ecannot'});

my @files = &raw_files();
@files || &error($text{'raw_enone'});
my $f = $in{'file'} ? &raw_file_by_key($in{'file'})
		    : (grep { !$_->{'secret'} || $access{'secrets'} == 2 } @files)[0];
$f || &error($text{'raw_esecret'});

&ui_print_header(undef, $text{'raw_title'}, "", "raw", 1, 0, 0,
		 &ui_config_link('sec_conflink'));

print &ui_alert_box($text{'raw_warn'}, 'warn');

# File chooser. Only the files the ACL actually permits are offered.
my @sel = map { [ $_->{'key'}, $_->{'desc'} ] }
	      grep { !$_->{'secret'} || $access{'secrets'} == 2 } @files;
print &ui_form_start("edit_raw.cgi", "get");
print &ui_table_start($text{'raw_choose'}, undef, 2);
print &ui_table_row($text{'raw_file'},
	&ui_select("file", $f->{'key'}, \@sel, 1, 0, 0, 0,
		   "onChange='form.submit()'"));
print &ui_table_end();
print &ui_form_end();

my $lref = &read_file_lines($f->{'path'}, 1);
print &ui_form_start("save_raw.cgi", "post");
print &ui_hidden("file", $f->{'key'});
print &ui_table_start(&text('raw_editing', "<tt>".&html_escape($f->{'path'})."</tt>"),
		      undef, 1);
print &ui_table_row(undef,
	&ui_textarea("data", join("\n", @$lref), 25, 100, undef, 0, "style='font-family:monospace'"),
	1);
print &ui_table_end();
print &ui_form_end([ [ undef, $text{'save'} ],
		     $access{'apply'} ? ( [ 'apply', $text{'raw_saveapply'} ] ) : ( ) ]);

&ui_print_footer("", $text{'index_return'});
