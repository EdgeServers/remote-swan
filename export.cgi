#!/usr/bin/perl
# export.cgi
# Download one tunnel as a configuration fragment.
#
# Download only. The stock module offers a "save to file" mode that writes to whatever
# server path is in $in{'file'} (ipsec/export.cgi:22-27) -- an arbitrary file write, as
# root, from a request parameter. Not reproduced here.

require './remotswan-lib.pl';
&ReadParse();
$access{'tunnels'} || &error($text{'edit_ecannot'});

my $name = &valid_tunnel_name($in{'name'});
my $t = &get_tunnel($name) || &error($text{'edit_egone'});
my $raw = $t->{'raw'} || &error($text{'export_eraw'});

# Take the tunnel's own lines verbatim out of the file it lives in, rather than
# re-rendering from the model: an export should be what is actually configured,
# comments and all, not this module's idea of it.
my $file = $t->{'backend'} eq 'swanctl' ? $raw->{'file'} : $raw->{'file'};
my $lref = &read_file_lines($file, 1);
my @lines = @$lref[$raw->{'line'} .. $raw->{'eline'}];

if ($in{'show'}) {
	&ui_print_header(undef, $text{'export_title'}, "", "export");
	print &ui_alert_box(&text('export_from', "<tt>".&html_escape($file)."</tt>"), 'info');
	print "<pre>",&html_escape(join("\n", @lines)),"</pre>\n";
	&ui_print_footer("edit_tunnel.cgi?name=".&urlize($name), $text{'export_return'},
			 "", $text{'index_return'});
	exit;
	}

my $out = join("\n", @lines)."\n";
print "Content-type: text/plain\n";
print "Content-length: ".length($out)."\n";
print "Content-Disposition: attachment; filename=\"".$name.".conf\"\n";
print "\n";
print $out;
