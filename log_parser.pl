# log_parser.pl
# Renders this module's actions for Webmin > Webmin Actions Log.

do './remotswan-lib.pl';

# parse_webmin_log(user, script, action, type, object, &params, long)
sub parse_webmin_log
{
my ($user, $script, $action, $type, $object, $p, $long) = @_;
if ($type) {
	return &text('log_'.$action.'_'.$type, "<tt>".&html_escape($object)."</tt>");
	}
return $text{'log_'.$action} || $action;
}

1;
