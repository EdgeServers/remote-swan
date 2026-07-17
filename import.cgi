#!/usr/bin/perl
# import.cgi
# Add tunnels from a pasted or uploaded configuration fragment.
#
# Paste or upload only. The stock module also reads an arbitrary server-side path from
# $in{'file'} (ipsec/import.cgi:17-24); that is a file-read primitive as root and is not
# reproduced here.

require './remotswan-lib.pl';
&ReadParseMime();
&error_setup($text{'import_err'});
$access{'tunnels'} == 2 || &error($text{'edit_ecannot'});
&check_writable();

my $backend = &detect_backend() || &error($text{'edit_ebackend'});

my $data = $in{'upload'} =~ /\S/ ? $in{'upload'} : $in{'data'};
$data =~ /\S/ || &error($text{'import_eempty'});
$data =~ s/\r\n/\n/g;

# Parse the fragment in a temp file first. Importing something that does not parse would
# leave the real config broken with no clue where it came from.
my $tmp = &transname();
&open_lock_tempfile(my $th, ">$tmp");
&print_tempfile($th, $data."\n");
&close_tempfile($th);

my @found;
if ($backend eq 'swanctl') {
	&load_backend('swanctl');
	my $tree = eval { &parse_swanctl($tmp) };
	$@ && do { unlink($tmp); &error(&text('raw_eparse', &html_escape("$@"))) };
	foreach my $c (&swanctl_sections($tree, 'connections')) {
		push(@found, grep { $_->{'section'} } @{$c->{'members'}});
		}
	# A bare "net-net { ... }" with no surrounding connections{} is what someone gets
	# by copying a conn out of a file. Accept it rather than being pedantic.
	if (!@found) {
		@found = grep { $_->{'section'} && $_->{'name'} ne 'secrets' &&
				$_->{'name'} ne 'pools' } @$tree;
		}
	}
else {
	&load_backend('stroke');
	my $conf = &get_stroke_config($tmp);
	@found = grep { $_->{'type'} eq 'conn' && $_->{'name'} ne '%default' } @$conf;
	}
unlink($tmp);
@found || &error($text{'import_enone'});

# Refuse the whole import if any name already exists, rather than importing half of it
# and leaving the user to work out which half.
my %have = map { $_->{'name'} => 1 } &list_tunnels();
my @clash = grep { $have{$_->{'name'}} } @found;
@clash && &error(&text('import_eclash',
		       join(", ", map { &html_escape($_->{'name'}) } @clash)));

my $file = $backend eq 'swanctl' ? &swanctl_addfile() : $config{'ipsec_conf'};
&lock_file($file);
my $lref = &read_file_lines($file);
my $n = 0;
foreach my $c (@found) {
	# Copy the fragment's own lines verbatim. Round-tripping through the canonical
	# model would silently drop anything the model does not cover -- an import should
	# preserve what was handed to it.
	my @src = split(/\n/, $data, -1);
	my @body = @src[$c->{'line'} .. $c->{'eline'}];
	if ($backend eq 'swanctl') {
		my $tree2 = &parse_swanctl($file);
		my ($conns) = &swanctl_sections($tree2, 'connections');
		if (!$conns) {
			push(@$lref, "connections {", "}");
			&flush_file_lines($file);
			$tree2 = &parse_swanctl($file);
			($conns) = &swanctl_sections($tree2, 'connections');
			$lref = &read_file_lines($file);
			}
		splice(@$lref, $conns->{'eline'}, 0, @body);
		&flush_file_lines($file);
		$lref = &read_file_lines($file);
		}
	else {
		push(@$lref, "", @body);
		}
	$n++;
	}
&flush_file_lines($file);
&unlock_file($file);

&webmin_log("import", undef, $n);
&redirect("");
