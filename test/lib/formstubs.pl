# test/lib/formstubs.pl
# The ui_* layer, stubbed, plus a model of what a browser would submit for a given render.
#
# Shared by test/form-render.pl (which asserts on the rendered form) and test/save-path.pl
# (which feeds browser_post() to the real save CGIs). It lives in its own file because both
# of those end in exit(), so neither can be `do`ne from the other.
# The ui_* layer, stubbed. Each returns something identifiable so the assertions below can
# look for real structure rather than just "it did not die".
#
# Each stub ALSO records the field into %FIELD, including whether it was rendered disabled.
# That last part is not decoration: Webmin renders a disabled field as disabled="true"
# (ui-lib.pl:1055) and browsers do not submit disabled inputs, so a field's disabled flag
# decides whether the save CGI ever sees it. An earlier version of this file ignored the
# flag, which is precisely why "saving an existing tunnel is impossible" shipped unnoticed.
#
# The disabled argument is at a DIFFERENT position in each helper. Positions verified
# against /usr/share/webmin/ui-lib.pl -- getting one wrong silently restores the blind spot:
#
#   ui_textbox($name,$value,$size,$dis,...)                        1044   -> 4th (idx 3)
#   ui_password($name,$value,$size,$dis,...)                       1158   -> 4th (idx 3)
#   ui_radio($name,$value,$opts,$dis)                              1385   -> 4th (idx 3)
#   ui_yesno_radio($name,$value,$yes,$no,$dis)                     1427   -> 5th (idx 4)
#   ui_checkbox($name,$value,$label,$sel,$tags,$dis)               1504   -> 6th (idx 5)
#   ui_textarea($name,$value,$rows,$cols,$wrap,$dis,...)           1580   -> 6th (idx 5)
#   ui_opt_textbox($name,$value,$size,$opt1,$opt2,$dis,...)        1677   -> 6th (idx 5)
#   ui_select($name,$value,$opts,$size,$multi,$missing,$dis,...)   1219   -> 7th (idx 6)
our %FIELD;
sub field { my ($kind, $name, $value, $dis, $sel) = @_;
            $FIELD{$name} = { 'kind' => $kind, 'value' => $value,
                              'disabled' => $dis ? 1 : 0, 'selected' => $sel };
            return defined($value) ? $value : "\0undef"; }
{
  no strict 'refs';
  my %stub = (
    ui_print_header => sub { $::OUT .= "[header]" },
    ui_print_footer => sub { $::OUT .= "[footer]" },
    ui_form_start   => sub { "[form action=$_[0]]" },
    ui_form_end     => sub { "[/form]" },
    ui_hidden       => sub { &field('hidden', $_[0], $_[1], 0); "[hidden $_[0]=$_[1]]" },
    ui_tabs_start   => sub { "[tabs sel=$_[2]]" },
    ui_tabs_end     => sub { "[/tabs]" },
    ui_tabs_start_tab => sub { "[tab $_[1]]" },
    ui_tabs_end_tab => sub { "[/tab]" },
    ui_table_start  => sub { "[table $_[0]]" },
    ui_table_end    => sub { "[/table]" },
    ui_table_hr     => sub { "[hr]" },
    ui_table_row    => sub { "[row $_[0] :: $_[1]]" },
    ui_textbox      => sub { "[text $_[0]=".&field('text',$_[0],$_[1],$_[3])."]" },
    ui_password     => sub { "[pass $_[0]=".&field('pass',$_[0],$_[1],$_[3])."]" },
    ui_textarea     => sub { &field('area', $_[0], $_[1], $_[5]); "[area $_[0]]" },
    ui_opt_textbox  => sub { "[opt $_[0]=".&field('opt',$_[0],$_[1],$_[5])."]" },
    ui_select       => sub { "[sel $_[0]=".&field('sel',$_[0],$_[1],$_[6])."]" },
    ui_radio        => sub { "[radio $_[0]=".&field('radio',$_[0],$_[1],$_[3])."]" },
    ui_yesno_radio  => sub { "[yn $_[0]=".&field('yn',$_[0],$_[1],$_[4])."]" },
    ui_checkbox     => sub { &field('cb', $_[0], $_[1], $_[5], $_[3]);
                             "[cb $_[0]=$_[1] sel=$_[3]]" },
    ui_submit       => sub { "[submit $_[1]:$_[0]]" },
    ui_link         => sub { "[link $_[0]]" },
    ui_help         => sub { "[?]" },
    ui_alert_box    => sub { "[alert $_[0]]" },
    quote_escape    => sub { $_[0] },
  );
  *{"main::$_"} = $stub{$_} foreach (keys %stub);
}
# Printing goes to a buffer, so each render can be inspected.
our $OUT = "";

# browser_post()
# The %in a browser would actually submit for the form just rendered. This is the whole
# point of recording the disabled flag -- it models the submission rules the save CGIs are
# written against:
#   - a disabled field is not submitted AT ALL (not as empty: absent)
#   - an unchecked checkbox is not submitted
#   - a ui_opt_textbox submits its textbox plus a <name>_def flag when the default is in force
sub browser_post
{
my %in;
foreach my $n (keys %FIELD) {
	my $f = $FIELD{$n};
	next if ($f->{'disabled'});
	if ($f->{'kind'} eq 'cb') {
		$in{$n} = $f->{'value'} if ($f->{'selected'});
		next;
		}
	if ($f->{'kind'} eq 'opt') {
		# The radio pair: "default" selected exactly when there is no value.
		if (defined($f->{'value'}) && $f->{'value'} ne '') {
			$in{$n."_def"} = 0;
			$in{$n} = $f->{'value'};
			}
		else {
			$in{$n."_def"} = 1;
			$in{$n} = '';
			}
		next;
		}
	$in{$n} = defined($f->{'value'}) ? $f->{'value'} : '';
	}
return %in;
}

1;
