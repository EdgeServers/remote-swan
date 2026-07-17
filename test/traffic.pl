#!/usr/bin/perl
# test/traffic.pl -- per-connection traffic sampling, throughput, and the SVG chart.
#
# The load-bearing logic is throughput() with counter RESETS: swanctl's byte counters go
# back to zero when an SA rekeys or reconnects, and a naive (new-old)/dt would draw a huge
# negative spike. This proves it never does.
use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text, %access, $module_var_directory);
chdir("/home/desktop/projects/remotSwan");
&read_file("./config-debian-linux", \%config);
&read_file("./lang/en", \%text);
$module_var_directory = "/tmp/rswan-var-test"; system("rm","-rf",$module_var_directory);
mkdir($module_var_directory);
do './swanctl-parse-lib.pl'; die $@ if $@;
do './swanctl-backend.pl'; die $@ if $@;
do './remotswan-lib.pl'; die $@ if $@;
do './traffic-lib.pl'; die $@ if $@;

my ($pass,$fail)=(0,0);
sub ok { my $m = pop; my $c = @_ ? $_[0] : 0;
         if($c){$pass++} else {$fail++; print "  FAIL: $m\n"} return $c ? 1 : 0; }
sub is { my ($g,$w,$m)=@_; &ok(defined($g)&&$g eq $w,"$m: got '".(defined($g)?$g:'undef')."' want '$w'"); }

print "== counter parse from a real --list-sas block ==\n";
{ no warnings 'redefine'; *main::backquote_command = sub { $?=0; return <<'C'; };
hq: #1, ESTABLISHED, IKEv2, abc_i def_r
  hq: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256
    in  c4723b2e,      4200000 bytes,     3100 packets
    out c7b35a02,      1100000 bytes,     1450 packets
  hq: #2, reqid 2, INSTALLED, TUNNEL, ESP:AES_CBC-256
    in  aaaa1111,       300000 bytes,      210 packets
    out bbbb2222,       700000 bytes,      480 packets
C
}
my @sas = &swanctl_list_sas();
&is(scalar(grep { $_->{'child'} } @sas), 2, "two child SAs");
my $tr = &sas_traffic(\@sas);
&is($tr->{'hq'}->{'bytes_in'}, 4500000, "per-conn bytes_in SUMS both children (4.2M+0.3M)");
&is($tr->{'hq'}->{'bytes_out'}, 1800000, "per-conn bytes_out sums (1.1M+0.7M)");
&is($tr->{'hq'}->{'packets_in'}, 3310, "per-conn packets_in sums");

print "== sample store: append, trim to N, round-trip ==\n";
&record_sample({ 'hq' => { bytes_in=>1000, bytes_out=>500, packets_in=>10, packets_out=>5 } }, 100);
&record_sample({ 'hq' => { bytes_in=>3000, bytes_out=>1500, packets_in=>30, packets_out=>15 } }, 110);
my $s = &load_samples();
&is(scalar(@{$s->{'hq'}}), 2, "two samples stored");
&is($s->{'hq'}->[0]->{'bin'}, 1000, "first sample bytes_in");
&is($s->{'hq'}->[1]->{'t'}, 110, "second sample timestamp");
# trim: push 40 samples, keep only last 30
for my $i (1..40) { &record_sample({ 'hq'=>{bytes_in=>$i*100,bytes_out=>0,packets_in=>0,packets_out=>0} }, 200+$i); }
$s = &load_samples();
&is(scalar(@{$s->{'hq'}}), $traffic_keep, "trimmed to \$traffic_keep=$traffic_keep per conn");
&is($s->{'hq'}->[-1]->{'bin'}, 4000, "newest sample kept (i=40 -> 4000)");
&is($s->{'hq'}->[0]->{'t'}, 200+11, "oldest kept is sample 11 (40-30+1)");

print "== throughput: basic rate ==\n";
my $rates = &throughput([
  { t=>0,  bin=>0,     bout=>0 },
  { t=>10, bin=>10000, bout=>5000 } ]);
&is(scalar(@$rates), 1, "one interval from two samples");
&is($rates->[0]->{'in'}, 1000, "in rate = 10000/10s = 1000 B/s");
&is($rates->[0]->{'out'}, 500, "out rate = 5000/10s");

print "== throughput: COUNTER RESET must not go negative ==\n";
# SA rekeyed between sample 2 and 3: counter dropped from 10000 to 2000.
$rates = &throughput([
  { t=>0,  bin=>0,     bout=>0 },
  { t=>10, bin=>10000, bout=>0 },
  { t=>20, bin=>2000,  bout=>0 } ]);    # <-- reset: 2000 < 10000
&is(scalar(@$rates), 2, "two intervals");
&ok($rates->[1]->{'in'} >= 0, "reset interval rate must NOT be negative");
&is($rates->[1]->{'in'}, 200, "reset attributes the NEW counter over dt: 2000/10s = 200");
&ok($rates->[0]->{'in'} == 1000, "the interval before the reset is unaffected");

print "== throughput: uneven dt handled by real elapsed time ==\n";
$rates = &throughput([
  { t=>0,   bin=>0,     bout=>0 },
  { t=>5,   bin=>5000,  bout=>0 },      # 5s -> 1000 B/s
  { t=>105, bin=>15000, bout=>0 } ]);   # 100s -> 100 B/s
&is($rates->[0]->{'in'}, 1000, "short interval rate");
&is($rates->[1]->{'in'}, 100, "long interval rate uses actual 100s gap, not a fixed step");

print "== throughput: same-second samples skipped (no div by zero) ==\n";
$rates = &throughput([ { t=>50,bin=>0,bout=>0 }, { t=>50,bin=>9,bout=>0 }, { t=>60,bin=>100,bout=>0 } ]);
&is(scalar(@$rates), 1, "the dt=0 interval is dropped");

print "== SVG chart is well-formed ==\n";
my $svg = &svg_chart(&throughput([
  { t=>0,bin=>0,bout=>0 }, { t=>10,bin=>10000,bout=>5000 }, { t=>20,bin=>12000,bout=>9000 } ]));
&ok($svg =~ /<svg\b/ && $svg =~ /<\/svg>/, "has <svg>..</svg>");
&is(scalar(()=$svg=~/<polyline/g), 2, "two polylines (in + out)");
&ok($svg =~ /stroke-dasharray/, "the out series is dashed");
&ok($svg !~ /-?\d+\.\d*e/i && $svg !~ /,-\d/, "no scientific notation / stray negatives in coords");
# balanced angle-bracket tags (rough): every < has a matching >
&is(scalar(()=$svg=~/</g), scalar(()=$svg=~/>/g), "angle brackets balance");
# not enough data -> empty state, not a broken chart
my $empty = &svg_chart([]);
&ok($empty !~ /<svg/ && $empty =~ /rswan-chart-empty/, "empty rates -> waiting message, not a chart");

print "== byte / rate formatting boundaries ==\n";
&is(&fmt_bytes(0), '0 B', "zero");
&is(&fmt_bytes(512), '512 B', "bytes");
&is(&fmt_bytes(1024), '1.0 KB', "1 KiB");
&is(&fmt_bytes(1536), '1.5 KB', "1.5 KiB");
&is(&fmt_bytes(1048576), '1.0 MB', "1 MiB");
&is(&fmt_bytes(1610612736), '1.5 GB', "1.5 GiB");
&is(&fmt_rate(2048), '2.0 KB/s', "rate suffix");

print "\n== $pass passed, $fail failed ==\n";
exit($fail?1:0);
