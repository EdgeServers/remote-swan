# Minimal stand-in for WebminCore: implements only the primitives service-lib.pl and
# remotswan-lib.pl actually call, so the detection logic can be exercised without root.
package WebminCore;
require Exporter; our @ISA = qw(Exporter);
our @EXPORT = qw(has_command backquote_command read_file_lines flush_file_lines read_file
                 text error init_config html_escape urlize ui_text_color
                 check_ipaddress check_ip6address backquote_logged lock_file unlock_file
                 get_module_acl make_dir open_lock_tempfile print_tempfile
                 close_tempfile set_ownership_permissions read_file_contents);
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
sub check_ipaddress {
  my ($a)=@_; return 0 if !defined $a;
  return 0 if $a !~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/;
  return $1<256 && $2<256 && $3<256 && $4<256 ? 1 : 0; }
sub check_ip6address {   # mirrors webmin's: hex groups, optional :: compression
  my ($a)=@_; return 0 if !defined $a || $a !~ /:/;
  return 0 if $a =~ /:::/ || ($a =~ tr/:/:/) > 7;
  my $dc = () = $a =~ /::/g; return 0 if $dc > 1;
  my @g = split(/:/, $a, -1);
  for (@g) { next if $_ eq ''; return 0 if !/^[0-9a-fA-F]{1,4}$/; }
  return 1; }
sub backquote_logged { my ($c)=@_; return `$c`; }
sub lock_file { 1; } sub unlock_file { 1; }
sub get_module_acl {
  # The real one falls back to the module's defaultacl when a user has no explicit
  # ACL (web-lib-funcs.pl:4861). That fallback is what the module relies on, so the
  # stub models it rather than returning a blank hash.
  my %rv; read_file("/home/desktop/projects/remotSwan/defaultacl", \%rv); return %rv; }
sub make_dir { my ($d,$p)=@_; return 1 if -d $d;
  my @parts = split(m!/!, $d); my $cur='';
  for my $x (@parts) { next if $x eq ''; $cur.="/$x"; mkdir($cur, $p||0755); }
  return -d $d; }
sub open_lock_tempfile { my (undef,$spec)=@_; my $f=$spec; $f=~s/^>+//;
  open($_[0], ">", $f) or die "open_lock_tempfile $f: $!"; return $_[0]; }
sub print_tempfile { my $fh=shift; print $fh @_; }
sub close_tempfile { my $fh=shift; close($fh); }
sub set_ownership_permissions { my ($u,$g,$m,$f)=@_; chmod($m,$f) if defined $m; return 1; }
sub read_file_contents { my ($f)=@_; local $/; open(my $h,"<",$f) or return undef;
  my $x=<$h>; close($h); return $x; }
sub init_config { 1; }   # the real one needs root (miniserv.conf is 0600)
sub html_escape { my ($s)=@_; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; return $s; }
sub urlize { my ($s)=@_; $s =~ s/([^A-Za-z0-9])/sprintf("%%%02X",ord($1))/ge; return $s; }
sub ui_text_color { my ($t,$c)=@_; return "[$c]$t"; }
sub text { my ($k,@a)=@_; my $t = $main::text{$k} // $k;
           $t =~ s/\$(\d)/$a[$1-1]/g; return $t; }
sub error { die "@_\n"; }
1;
