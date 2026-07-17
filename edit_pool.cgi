#!/usr/bin/perl
# edit_pool.cgi

require './remotswan-lib.pl';
&ReadParse();
$access{'pools'} == 2 || &error($text{'pool_eedit'});
&pools_supported() || &error($text{'pool_ebackend'});

my ($p, $new);
if ($in{'new'}) {
	$new = 1;
	$p = { 'name' => '', 'addrs' => '', 'attrs' => { } };
	}
else {
	$p = &get_pool($in{'name'}) || &error($text{'pool_egone'});
	}

&ui_print_header(undef, $new ? $text{'pool_title1'} : $text{'pool_title2'}, "", "pools");

print &ui_form_start("save_pool.cgi", "post");
print &ui_hidden("old", $p->{'name'});
print &ui_hidden("new", $new);
print &ui_table_start($text{'pool_header'}, undef, 2);

print &ui_table_row($text{'pool_name'},
	&ui_textbox("name", $p->{'name'}, 30, !$new).
	($new ? "" : " <i>".$text{'edit_namefixed'}."</i>"));

print &ui_table_row($text{'pool_addrs'},
	&ui_textbox("addrs", $p->{'addrs'}, 40)."<br>".$text{'pool_addrshint'});

print &ui_table_hr();

# The named attribute types from swanctl.conf(5). Anything else is legal too --
# "<attr> can be a numerical identifier" -- so unrecognised ones are shown read-only
# below rather than silently dropped on save.
foreach my $a (@pool_attr_types) {
	print &ui_table_row($text{'pool_a'.$a} || "<tt>$a</tt>",
		&ui_textbox("attr_$a", $p->{'attrs'}->{$a}, 40));
	}

my %known = map { $_ => 1 } @pool_attr_types;
my @other = grep { !$known{$_} } sort keys %{$p->{'attrs'}};
if (@other) {
	print &ui_table_row($text{'pool_other'},
		&ui_textarea("other_ro",
			     join("\n", map { "$_ = ".$p->{'attrs'}->{$_} } @other),
			     scalar(@other) + 1, 40, undef, 1)."<br>".
		$text{'pool_otherhint'}, 2);
	}

print &ui_table_end();

my @b = ( [ undef, $new ? $text{'create'} : $text{'save'} ] );
push(@b, [ 'delete', $text{'delete'} ]) if (!$new);
print &ui_form_end(\@b);

if (!$new) {
	my @users = &pool_users($p->{'name'});
	print "<p>",&text('pool_usedby', join(", ", map { "<tt>".&html_escape($_)."</tt>" }
					       @users)),"</p>\n" if (@users);
	}

&ui_print_footer("list_pools.cgi", $text{'pool_return'}, "", $text{'index_return'});
