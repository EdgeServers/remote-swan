# config_info.pl
# Validation for this module's own settings.
#
# Only config_post_save is defined here. config_save.cgi checks for config_form to decide
# whether a module has a custom editor; with only config_post_save present, the normal
# config.info editor is still used and this is called afterwards.

do './remotswan-lib.pl';

# config_post_save(&newconfig, &oldconfig)
# Runs AFTER the new settings have been written, so a bad value is already on disk. Put
# the old one back before complaining, rather than leaving the module configured with a
# setting we have just told the user is invalid.
sub config_post_save
{
my ($new, $old) = @_;
do './swanctl-backend.pl';
my $err = &check_swanctl_addfile($new->{'swanctl_addfile'}, $new->{'swanctl_dir'});
if ($err) {
	$new->{'swanctl_addfile'} = $old->{'swanctl_addfile'};
	&lock_file("$module_config_directory/config");
	&write_file("$module_config_directory/config", $new);
	&unlock_file("$module_config_directory/config");
	&error($err);
	}
}

1;
