#!/usr/bin/perl
# edit_tunnel.cgi
# Editor for one tunnel, new or existing.
#
# The form itself lives in tunnel-form.pl, because save_tunnel.cgi draws it too -- see the
# comment there. This script only decides WHICH tunnel is being edited.

require './remotswan-lib.pl';
require './tunnel-form.pl';
&ReadParse();

$access{'tunnels'} || &error($text{'edit_ecannot'});
my $backend = &detect_backend() || &error($text{'edit_ebackend'});

my ($t, $new);
if ($in{'new'}) {
	$new = 1;
	# Sensible defaults for a fresh site-to-site tunnel.
	$t = &new_tunnel_defaults($backend);
	}
else {
	$t = &get_tunnel($in{'name'}) || &error($text{'edit_egone'});
	$t->{'kind'} eq 'default' && &error($text{'edit_edefault'});
	}

&show_tunnel_form($t, $new, $backend, 0);
