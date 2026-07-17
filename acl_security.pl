# acl_security.pl
# Per-user access control, for Webmin > Webmin Users.

do './remotswan-lib.pl';

# acl_security_form(&options)
sub acl_security_form
{
my ($o) = @_;
print &ui_table_row($text{'acl_tunnels'},
	&ui_radio("tunnels", int($o->{'tunnels'}),
		  [ [ 2, $text{'acl_edit'} ], [ 1, $text{'acl_view'} ],
		    [ 0, $text{'acl_none'} ] ]));

# Secrets are separate from tunnels, and default to none: someone who may reshape the
# VPN topology does not automatically get to read every pre-shared key on the box.
print &ui_table_row($text{'acl_secrets'},
	&ui_radio("secrets", int($o->{'secrets'}),
		  [ [ 2, $text{'acl_edit'} ], [ 1, $text{'acl_view'} ],
		    [ 0, $text{'acl_none'} ] ]));

print &ui_table_row($text{'acl_certs'},
	&ui_radio("certs", int($o->{'certs'}),
		  [ [ 2, $text{'acl_edit'} ], [ 1, $text{'acl_view'} ],
		    [ 0, $text{'acl_none'} ] ]));

print &ui_table_row($text{'acl_apply'}, &ui_yesno_radio("apply", int($o->{'apply'})));
print &ui_table_row($text{'acl_control'}, &ui_yesno_radio("control", int($o->{'control'})));
print &ui_table_row($text{'acl_up'}, &ui_yesno_radio("up", int($o->{'up'})));
print &ui_table_row($text{'acl_logs'}, &ui_yesno_radio("logs", int($o->{'logs'})));
print &ui_table_row($text{'acl_raw'}, &ui_yesno_radio("raw", int($o->{'raw'})));
print &ui_table_row($text{'acl_sysinfo'}, &ui_yesno_radio("sysinfo", int($o->{'sysinfo'})));
}

# acl_security_save(&options)
sub acl_security_save
{
my ($o) = @_;
foreach my $k ('tunnels', 'secrets', 'certs') {
	$o->{$k} = $in{$k};
	}
foreach my $k ('apply', 'control', 'up', 'logs', 'raw', 'sysinfo') {
	$o->{$k} = $in{$k};
	}
}

1;
