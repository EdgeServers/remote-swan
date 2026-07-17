use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our %config; our %text;
WebminCore::read_file("/home/desktop/projects/remotSwan/config-debian-linux", \%config);
chdir("/home/desktop/projects/remotSwan");
do './service-lib.pl'; die "service-lib: $@" if $@;
# remotswan-lib.pl's BEGIN{use WebminCore} + init_config() need root, so pull in just
# the two subs under test rather than the whole file.
eval q{
  sub detect_backend {
    return $config{'backend'} if ($config{'backend'} =~ /^(swanctl|stroke)$/);
    my %s = &backend_states();
    return 'swanctl' if ($s{'swanctl'}->{'active'});
    return 'stroke'  if ($s{'stroke'}->{'active'});
    return 'swanctl' if ($s{'swanctl'}->{'installed'} && $s{'swanctl'}->{'has_conns'});
    return 'stroke'  if ($s{'stroke'}->{'installed'}  && $s{'stroke'}->{'has_conns'});
    return 'swanctl' if ($s{'swanctl'}->{'installed'});
    return 'stroke'  if ($s{'stroke'}->{'installed'});
    return undef; }
}; die $@ if $@;
print "detect_backend  = ".(&detect_backend() // '(undef)')."\n";
print "backend_conflict= ".&backend_conflict()."\n\n";
my %s = &backend_states();
for my $b ('swanctl','stroke') { my $u=$s{$b}->{'unit'};
  printf("%-8s installed=%d active=%d enabled=%d has_conns=%d\n",$b,
    $s{$b}->{'installed'},$s{$b}->{'active'},$s{$b}->{'enabled'},$s{$b}->{'has_conns'});
  if($u){ printf("         unit=%s\n         names=%s\n         exec=%s\n",
                 $u->{'id'}, join(" ",@{$u->{'names'}}), $u->{'exec'}); }
  else  { print  "         unit=(none found)\n"; } }
