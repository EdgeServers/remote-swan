#!/usr/bin/perl
# edit_secret.cgi

require './remotswan-lib.pl';
&ReadParse();
$access{'secrets'} == 2 || &error($text{'sec_eedit'});

my ($s, $new);
if ($in{'new'}) {
	$new = 1;
	$s = { 'type' => $in{'type'} || 'psk', 'ids' => [ ], 'secret' => '' };
	}
else {
	$s = &get_secret($in{'idx'}) || &error($text{'sec_egone'});
	}

&ui_print_header(undef, $new ? $text{'sec_title1'} : $text{'sec_title2'}, "", "secrets");

print &ui_form_start("save_secret.cgi", "post");
print &ui_hidden("idx", $in{'idx'});
print &ui_hidden("new", $new);
print &ui_table_start($text{'sec_header'}, undef, 2);

print &ui_table_row($text{'sec_type'},
	&ui_select("type", $s->{'type'}, [ &secret_types() ], 1, 0, 0, !$new));

print &ui_table_row($text{'sec_ids'},
	&ui_textarea("ids", join("\n", @{$s->{'ids'} || []}), 3, 40).
	"<br>".$text{'sec_idshint'});

my $iskey = $s->{'type'} =~ /^(private|rsa|ecdsa|pkcs8|pkcs12)$/;
if ($iskey) {
	print &ui_table_row($text{'sec_file'},
		&ui_textbox("file", $s->{'file'}, 40)." ".$text{'sec_filehint'});
	print &ui_table_row($text{'sec_passphrase'},
		&ui_password("secret", $s->{'secret'}, 30)." ".$text{'sec_passhint'});
	}
else {
	# ui_password so it is not shoulder-surfable and not stored by the browser's
	# form autofill.
	print &ui_table_row($text{'sec_value'},
		&ui_password("secret", $s->{'secret'}, 40, 0, 200, "autocomplete=off").
		"<br>".
		&ui_checkbox("gen", 1, $text{'sec_gen'}, 0).
		"<br>".$text{'sec_genhint'});
	}

print &ui_table_end();
print &ui_form_end([ [ undef, $new ? $text{'create'} : $text{'save'} ],
		     $new ? ( ) : ( [ 'delete', $text{'delete'} ] ) ]);

&ui_print_footer("list_secrets.cgi", $text{'sec_return'}, "", $text{'index_return'});
