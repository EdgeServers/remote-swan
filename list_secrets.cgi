#!/usr/bin/perl
# list_secrets.cgi
# Pre-shared keys, EAP passwords and private-key references.

require './remotswan-lib.pl';
&ReadParse();
$access{'secrets'} || &error($text{'sec_ecannot'});

&ui_print_header(undef, $text{'sec_title'}, "", "secrets", 1, 0, 0,
		 &ui_config_link('sec_conflink'));

my $backend = &detect_backend() || &error($text{'edit_ebackend'});
my @secs = &list_secrets_all();

# swanctl never returns secrets over vici -- `swanctl --list-conns` omits them entirely --
# so everything here is read from the file. Say so, rather than let someone believe this
# reflects what the daemon has loaded.
print &ui_alert_box($text{'sec_fromfile'}, 'info');

if (!@secs) {
	print "<p>",$text{'sec_none'},"</p>\n";
	}
else {
	my @rows;
	foreach my $s (@secs) {
		my $ids = @{$s->{'ids'}} ? &html_escape(join(", ", @{$s->{'ids'}}))
					 : "<i>".$text{'sec_anyid'}."</i>";
		# Masked by default. Revealing is a separate, explicitly-permitted action --
		# never something a list view does on its own.
		my $val;
		if ($s->{'type'} =~ /^(private|rsa|ecdsa|pkcs8|pkcs12)$/) {
			$val = $s->{'file'} ? "<tt>".&html_escape($s->{'file'})."</tt>"
					    : "<i>".$text{'sec_inline'}."</i>";
			}
		elsif ($access{'secrets'} == 2 && $in{'reveal'} eq $s->{'idx'}) {
			$val = "<tt>".&html_escape($s->{'secret'})."</tt>";
			}
		else {
			$val = &mask_secret($s->{'secret'});
			$val .= " ".&ui_link("list_secrets.cgi?reveal=".&urlize($s->{'idx'}),
					     "<small>".$text{'sec_reveal'}."</small>")
				if ($access{'secrets'} == 2 && $s->{'secret'} ne '');
			}
		push(@rows, [
		    &ui_link("edit_secret.cgi?idx=".&urlize($s->{'idx'}),
			     $s->{'name'} ? &html_escape($s->{'name'})
					  : $text{'sec_t'.$s->{'type'}} || $s->{'type'}),
		    $text{'sec_t'.$s->{'type'}} || uc($s->{'type'}),
		    $ids, $val ]);
		}
	print &ui_columns_table([ $text{'sec_hname'}, $text{'sec_htype'},
				  $text{'sec_hids'}, $text{'sec_hvalue'} ],
				100, \@rows);
	}

if ($access{'secrets'} == 2) {
	print &ui_link("edit_secret.cgi?new=1&type=psk", $text{'sec_addpsk'}),"&nbsp;&nbsp;\n";
	print &ui_link("edit_secret.cgi?new=1&type=eap", $text{'sec_addeap'}),"\n";
	}

&ui_print_footer("", $text{'index_return'});
