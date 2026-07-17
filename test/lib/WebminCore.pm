# Minimal stand-in for WebminCore: implements only the primitives service-lib.pl and
# remotswan-lib.pl actually call, so the detection logic can be exercised without root.
package WebminCore;
require Exporter; our @ISA = qw(Exporter);
our @EXPORT = qw(has_command backquote_command read_file_lines flush_file_lines read_file text error);
sub import { WebminCore->export_to_level(1, @_); }
sub has_command { my ($c)=@_; return undef if !$c;
  return -x $c ? $c : undef if $c =~ m!/!;
  foreach my $d (split(/:/, $ENV{PATH})) { return "$d/$c" if -x "$d/$c"; }
  return undef; }
sub backquote_command { my ($c)=@_; return `$c`; }
sub read_file { my ($f,$h)=@_; open(my $fh,"<",$f) or return 0;
                while(<$fh>){ chomp; next if /^#/ || !/\S/; /^([^=]+)=(.*)$/ and $h->{$1}=$2; }
                close($fh); return 1; }
our %FLC;
sub read_file_lines { my ($f,$ro)=@_; return $FLC{$f} if $FLC{$f};
  open(my $fh,"<",$f) or return ($FLC{$f}=[]); my @l=<$fh>; close($fh);
  s/\r?\n$// for @l; return ($FLC{$f}=\@l); }
sub flush_file_lines { my ($f)=@_; my @fs = $f ? ($f) : keys %FLC;
  for my $x (@fs){ next if !$FLC{$x}; open(my $fh,">",$x) or next;
    print $fh join("\n",@{$FLC{$x}}),"\n"; close($fh); delete $FLC{$x}; } }
sub text { return "text"; } sub error { die "@_\n"; }
1;
