#!/usr/bin/perl
# convert.cgi
# Migrate ipsec.conf tunnels to swanctl.conf.
#
# Deliberately conservative, and deliberately loud about what it cannot do:
#
#  * It only ever WRITES. Nothing in ipsec.conf is touched or removed -- if the result is
#    wrong, the original is still there and the fix is to delete the new file.
#  * It reports, per tunnel, what did not survive. A migration tool that says "done" while
#    having quietly dropped a setting is worse than no migration tool, because the failure
#    surfaces later as a tunnel that behaves subtly differently.
#  * Secrets are NOT converted. ipsec.secrets and swanctl secrets are structurally
#    unrelated, and a half-converted secret is a tunnel that authenticates against nothing.
#    They are listed so the user knows what is still to do.

require './remotswan-lib.pl';
&ReadParse();
$access{'tunnels'} == 2 || &error($text{'edit_ecannot'});

# Both stacks must be present: read from one, write to the other.
my %s = &backend_states();
$s{'stroke'}->{'installed'} || &error($text{'conv_enostroke'});
$s{'swanctl'}->{'installed'} || &error($text{'conv_enoswanctl'});

&ui_print_header(undef, $text{'conv_title'}, "", "backends");

# Read the stroke side explicitly, whichever backend is currently active.
do './stroke-backend.pl';
&error(&text('err_backendload', 'stroke-backend.pl', "$@")) if ($@);
my $conf = &get_stroke_config();
my @conns = grep { $_->{'type'} eq 'conn' && $_->{'name'} ne '%default' } @$conf;
my @tunnels = map { &stroke_to_canonical($conf, $_) } @conns;

if (!@tunnels) {
	print &ui_alert_box($text{'conv_none'}, 'info');
	&ui_print_footer("", $text{'index_return'});
	exit;
	}

# ---------------------------------------------------------------------------
# Dry run: show exactly what would happen, and what would not.
# ---------------------------------------------------------------------------
if (!$in{'confirm'}) {
	print &ui_alert_box($text{'conv_intro'}, 'warn');
	my @rows;
	foreach my $t (@tunnels) {
		my @warn = &conv_warnings($t);
		push(@rows, [ &html_escape($t->{'name'}),
			      $text{'kind_'.$t->{'kind'}},
			      @warn ? &ui_text_color(join("<br>", @warn), 'warn')
				    : &ui_text_color($text{'conv_clean'}, 'good') ]);
		}
	print &ui_columns_table([ $text{'conv_hname'}, $text{'conv_hkind'},
				  $text{'conv_hnotes'} ], 100, \@rows);

	do './swanctl-backend.pl';
	my $target = eval { &swanctl_addfile() };
	if ($@) { print &ui_alert_box($@, 'danger'); }
	else {
		print &ui_alert_box(&text('conv_target',
					  "<tt>".&html_escape($target)."</tt>"), 'info');
		my @sec = &list_stroke_secrets();
		print &ui_alert_box(&text('conv_secrets', scalar(@sec)), 'warn') if (@sec);
		print &ui_form_start("convert.cgi", "post");
		print &ui_hidden("confirm", 1);
		print &ui_form_end([ [ undef, $text{'conv_button'} ] ]);
		}
	&ui_print_footer("", $text{'index_return'});
	exit;
	}

# ---------------------------------------------------------------------------
# Do it
# ---------------------------------------------------------------------------
&error_setup($text{'conv_err'});
do './swanctl-backend.pl';
my $target = &swanctl_addfile();
my $dir = $target; $dir =~ s{/[^/]*$}{};
-d $dir || &make_dir($dir, 0750);

# Never overwrite an existing file: the user may already have tunnels there.
my %have;
if (-e $target) {
	my $save = $config{'swanctl_conf'};
	$config{'swanctl_conf'} = $target;
	%have = map { $_->{'name'} => 1 } eval { &list_swanctl_tunnels() };
	$config{'swanctl_conf'} = $save;
	}

my (@done, @skipped);
&lock_file($target);
foreach my $t (@tunnels) {
	if ($have{$t->{'name'}}) {
		push(@skipped, $t->{'name'});
		next;
		}
	my $copy = { %$t };
	$copy->{'backend'} = 'swanctl';
	delete $copy->{'raw'};
	delete $copy->{'file'};
	eval { &create_swanctl_tunnel($copy) };
	if ($@) { push(@skipped, $t->{'name'}." (".&html_escape("$@").")"); }
	else    { push(@done, $t->{'name'}); }
	}
&unlock_file($target);

print &ui_alert_box(&text('conv_done', scalar(@done),
			  "<tt>".&html_escape($target)."</tt>"), 'success');
print "<p>",&text('conv_didlist', join(", ", map { "<tt>".&html_escape($_)."</tt>" }
					     @done)),"</p>\n" if (@done);
print &ui_alert_box(&text('conv_skipped',
			  join(", ", map { "<tt>".&html_escape($_)."</tt>" } @skipped)),
		    'warn') if (@skipped);
print &ui_alert_box($text{'conv_next'}, 'info');
&webmin_log("convert", undef, scalar(@done));

&ui_print_footer("", $text{'index_return'});

# conv_warnings(&tunnel)
# What will not survive the conversion for this tunnel. Reported BEFORE the user commits.
sub conv_warnings
{
my ($t) = @_;
my @w;
# Inherited values become explicit: swanctl has ':' references, but mapping also= and
# conn %default onto them automatically would be guesswork, so the values are written
# out on each tunnel instead. That is correct but changes the file's shape.
push(@w, &text('conv_winherit', join(", ", sort keys %{$t->{'inherited'}})))
	if (%{$t->{'inherited'}});
# The unknown bucket is by definition what this module does not model, so it cannot be
# translated -- it can only be pointed at.
push(@w, &text('conv_wunknown', join(", ", sort keys %{$t->{'unknown'}})))
	if (%{$t->{'unknown'}});
# ipsec.conf's rightsourceip is an inline pool; swanctl wants a named pool in pools{}.
push(@w, $text{'conv_wpool'}) if ($t->{'remote'}->{'sourceip'});
push(@w, $text{'conv_wxauth'})
	if (grep { $_->{'auth'} =~ /^xauth/ }
		 (@{$t->{'local'}->{'auths'}}, @{$t->{'remote'}->{'auths'}}));
return @w;
}
