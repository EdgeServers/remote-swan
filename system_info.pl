# system_info.pl
# A tunnel summary for the Webmin dashboard.

do './remotswan-lib.pl';

# list_system_info()
# Returns dashboard panels, or nothing.
#
# foreign_available() and the sysinfo ACL are BOTH checked, as net/system_info.pl does:
# the dashboard renders for every user, and a user with no access to this module must not
# learn the VPN topology from it.
sub list_system_info
{
return ( ) if (!&foreign_available($module_name) || !$access{'sysinfo'});
return ( ) if (!$access{'tunnels'});
my $backend = &detect_backend() || return ( );

# A broken machine is the one thing worth interrupting the dashboard for.
if (&backend_conflict() eq 'error') {
	return ( { 'type' => 'html',
		   'desc' => $text{'index_title'},
		   'open' => 1,
		   'html' => &ui_alert_box($text{'banner_botherr'}, 'danger') } );
	}

my @tunnels = grep { $_->{'kind'} ne 'default' } &list_tunnels();
return ( ) if (!@tunnels);

my $running = &is_running();
my @sas = $running ? &list_sas() : ( );
my ($up, $down) = (0, 0);
foreach my $t (@tunnels) {
	&tunnel_status($t->{'name'}, \@sas) eq 'up' ? $up++ : $down++;
	}

my $html;
if (!$running) {
	$html = &ui_text_color(&text('sysinfo_stopped', scalar(@tunnels)), 'warn');
	}
elsif ($down) {
	$html = &ui_text_color(&text('sysinfo_some', $up, scalar(@tunnels)),
			       $up ? 'warn' : 'danger');
	}
else {
	$html = &ui_text_color(&text('sysinfo_all', $up), 'good');
	}
$html = "<a href='".&get_webprefix()."/$module_name/'>".$html."</a>";

return ( { 'type' => 'html',
	   'desc' => $text{'index_title'},
	   'open' => 1,
	   'html' => $html } );
}

1;
