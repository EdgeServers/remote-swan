# traffic-lib.pl
# Per-connection traffic sampling, throughput, and an inline-SVG chart.
#
# swanctl reports CUMULATIVE byte/packet counters per SA. To draw throughput over time we
# record a timestamped snapshot on each manual refresh and take the difference between
# consecutive snapshots. There is deliberately no background poller -- Webmin modules do
# not run daemons -- so the chart is as dense as the user's refreshing.
#
# Charts are hand-built SVG. authentic-theme bundles uPlot, but it is welded to that
# theme's websocket stats feed; remotSwan must render under any theme, so the chart carries
# no dependency at all.

# Where samples live. $module_var_directory is created by init_config()
# (/var/webmin/modules/remotswan). The file holds only byte counts -- no secrets.
sub traffic_store { return "$module_var_directory/traffic.samples"; }

# Keep at most this many samples per connection. Enough for a readable chart; old points
# fall off the end.
$traffic_keep = 30;

# record_sample(&traffic, [now])
# &traffic is the sas_traffic() hash: { conn => { bytes_in, bytes_out, packets_in,
# packets_out } }. Appends one row per connection, then trims to $traffic_keep per conn.
#
# 'now' is injectable so tests are deterministic; real callers omit it and get time().
sub record_sample
{
my ($traffic, $now) = @_;
$now = time() if (!defined($now));
my $file = &traffic_store();
my $lref = &read_file_lines($file);
foreach my $c (sort keys %$traffic) {
	my $t = $traffic->{$c};
	# conn is written last and space-free-checked so a name can never break parsing.
	next if ($c =~ /\s/);
	push(@$lref, join(" ", $now, int($t->{'bytes_in'}), int($t->{'bytes_out'}),
			       int($t->{'packets_in'}), int($t->{'packets_out'}), $c));
	}
&traffic_trim($lref);
&flush_file_lines($file);
}

# traffic_trim(&lines)
# In place: keep only the last $traffic_keep rows for each connection, preserving order.
sub traffic_trim
{
my ($lref) = @_;
my %count;
# Count per conn from the end, mark which rows to keep.
my @keep;
for (my $i = $#$lref; $i >= 0; $i--) {
	my $c = (split(/ /, $lref->[$i]))[5];
	next if (!defined($c));
	$keep[$i] = 1 if (++$count{$c} <= $traffic_keep);
	}
@$lref = map { $lref->[$_] } grep { $keep[$_] } (0 .. $#$lref);
}

# load_samples()
# Returns { conn => [ { t, bin, bout, pin, pout }, ... in time order ], ... }.
sub load_samples
{
my $lref = &read_file_lines(&traffic_store());
my %rv;
foreach my $l (@$lref) {
	my ($t, $bin, $bout, $pin, $pout, $c) = split(/ /, $l, 6);
	next if (!defined($c) || $c eq '' || $t !~ /^\d+$/);
	push(@{$rv{$c}}, { 't' => $t, 'bin' => $bin, 'bout' => $bout,
			   'pin' => $pin, 'pout' => $pout });
	}
return \%rv;
}

# throughput(&points)
# Given one connection's samples (time order), return a list of per-interval points:
#   [ { t, in => bytes/sec, out => bytes/sec }, ... ]  (one fewer than the sample count)
#
# THE load-bearing detail: swanctl's counters RESET to zero when an SA rekeys or the
# tunnel reconnects (a new SA starts counting from 0). So bytes[t] can be LESS than
# bytes[t-1]. Treating that as (negative)/dt would draw a huge downward spike. When a
# counter goes backwards we treat the interval as a reset and attribute the new counter
# value over the elapsed time -- never a negative rate.
sub throughput
{
my ($points) = @_;
my @rv;
for (my $i = 1; $i < @$points; $i++) {
	my $a = $points->[$i-1];
	my $b = $points->[$i];
	my $dt = $b->{'t'} - $a->{'t'};
	next if ($dt <= 0);           # same second, or clock went backwards -- skip
	my $din = $b->{'bin'}  >= $a->{'bin'}  ? $b->{'bin'}  - $a->{'bin'}  : $b->{'bin'};
	my $dout = $b->{'bout'} >= $a->{'bout'} ? $b->{'bout'} - $a->{'bout'} : $b->{'bout'};
	push(@rv, { 't' => $b->{'t'},
		    'in'  => $din  / $dt,
		    'out' => $dout / $dt });
	}
return \@rv;
}

# svg_chart(&rates, [width, height])
# Inline SVG line chart of throughput: 'in' solid, 'out' dashed, over time. &rates is the
# throughput() output. Returns an <svg> string, or an empty-state message when there is
# not yet enough data (a chart needs at least two samples => one rate point).
sub svg_chart
{
my ($rates, $w, $h) = @_;
$w ||= 460; $h ||= 140;
my $pad_l = 52; my $pad_b = 20; my $pad_t = 8; my $pad_r = 8;
my $iw = $w - $pad_l - $pad_r;
my $ih = $h - $pad_t - $pad_b;

if (!@$rates) {
	return "<div class='rswan-chart-empty' style='color:#888;padding:10px'>".
	       &html_escape($text{'live_chartwait'})."</div>";
	}

# Scale: 0 .. max rate across both series (with a little headroom).
my $max = 1;
foreach my $p (@$rates) {
	$max = $p->{'in'} if ($p->{'in'} > $max);
	$max = $p->{'out'} if ($p->{'out'} > $max);
	}
$max *= 1.1;

my $n = scalar(@$rates);
my $xstep = $n > 1 ? $iw / ($n - 1) : 0;
my $xy = sub {
	my ($i, $v) = @_;
	my $x = $pad_l + ($n > 1 ? $i * $xstep : $iw / 2);
	my $y = $pad_t + $ih - ($v / $max) * $ih;
	return (sprintf("%.1f", $x), sprintf("%.1f", $y));
	};

my @svg = ("<svg viewBox='0 0 $w $h' width='100%' height='$h' ".
	   "xmlns='http://www.w3.org/2000/svg' class='rswan-chart' role='img'>");
# axes
push(@svg, "<line x1='$pad_l' y1='$pad_t' x2='$pad_l' y2='".($pad_t+$ih).
	   "' stroke='#bbb' stroke-width='1'/>");
push(@svg, "<line x1='$pad_l' y1='".($pad_t+$ih)."' x2='".($pad_l+$iw)."' y2='".
	   ($pad_t+$ih)."' stroke='#bbb' stroke-width='1'/>");
# y labels: 0, mid, max
foreach my $frac (0, 0.5, 1) {
	my $v = $max * $frac;
	my $y = $pad_t + $ih - $frac * $ih;
	push(@svg, "<text x='".($pad_l-4)."' y='".sprintf("%.1f", $y+3).
		   "' font-size='9' text-anchor='end' fill='#888'>".
		   &html_escape(&fmt_rate($v))."</text>");
	push(@svg, "<line x1='$pad_l' y1='".sprintf("%.1f",$y)."' x2='".($pad_l+$iw).
		   "' y2='".sprintf("%.1f",$y)."' stroke='#eee' stroke-width='1'/>")
		if ($frac != 0);
	}
# x labels: first and last time
my @lt0 = localtime($rates->[0]->{'t'});
my @lt1 = localtime($rates->[$n-1]->{'t'});
push(@svg, "<text x='$pad_l' y='".($h-6)."' font-size='9' fill='#888'>".
	   sprintf("%02d:%02d:%02d", $lt0[2],$lt0[1],$lt0[0])."</text>");
push(@svg, "<text x='".($pad_l+$iw)."' y='".($h-6).
	   "' font-size='9' text-anchor='end' fill='#888'>".
	   sprintf("%02d:%02d:%02d", $lt1[2],$lt1[1],$lt1[0])."</text>");

# the two series
foreach my $series (['in', '#1f77b4', 'none'], ['out', '#d62728', '4 3']) {
	my ($key, $col, $dash) = @$series;
	my @pts;
	for (my $i = 0; $i < $n; $i++) {
		my ($x, $y) = $xy->($i, $rates->[$i]->{$key});
		push(@pts, "$x,$y");
		}
	my $da = $dash eq 'none' ? "" : " stroke-dasharray='$dash'";
	push(@svg, "<polyline points='".join(" ", @pts)."' fill='none' stroke='$col' ".
		   "stroke-width='1.5'$da/>");
	}
push(@svg, "</svg>");
return join("\n", @svg);
}

# chart_legend()
# The small key that goes with a chart. Kept out of the SVG so callers can place it.
sub chart_legend
{
return "<span style='font-size:11px;color:#888'>".
       "<span style='color:#1f77b4'>&#9472;&#9472;</span> ".&html_escape($text{'live_in'})."&nbsp;&nbsp;".
       "<span style='color:#d62728'>&#9476;&#9476;</span> ".&html_escape($text{'live_out'})."</span>";
}

# live_panel_html()
# The entire refreshable section: connection/SA table with live in/out totals and rates,
# a throughput chart per established connection, and the charon-log tail. Returns a string.
#
# Shared by list_sas.cgi (first, in-page render) and live_panel.cgi (the bare fragment the
# manual Refresh button fetches). record_sample() is called here so every render -- i.e.
# every refresh -- adds one point to the charts.
sub live_panel_html
{
my @out;
my $running = &is_running();

if (!$running) {
	push(@out, &ui_alert_box($text{'sas_stopped'}, 'warn'));
	return join("\n", @out);
	}

my @sas = &list_sas();
my $traffic = &sas_traffic(\@sas);
&record_sample($traffic);
my $samples = &load_samples();

# --- connection / SA table with live counters ---
my @rows;
foreach my $s (@sas) {
	my $col = $s->{'state'} =~ /ESTABLISHED|INSTALLED/ ? 'good' :
		  $s->{'state'} =~ /CONNECTING|REKEY/ ? 'warn' : 'danger';
	my $name = ($s->{'child'} ? "&nbsp;&nbsp;&nbsp;&#8627; " : "").
		   "<a href='edit_tunnel.cgi?name=".&urlize($s->{'conn'})."'>".
		   &html_escape($s->{'conn'})."</a>";
	my ($tin, $tout) = ("-", "-");
	if ($s->{'child'}) {
		$tin = &fmt_bytes($s->{'bytes_in'})." <span style='color:#888'>(".
		       ($s->{'packets_in'} || 0)." pkt)</span>";
		$tout = &fmt_bytes($s->{'bytes_out'})." <span style='color:#888'>(".
			($s->{'packets_out'} || 0)." pkt)</span>";
		}
	push(@rows, [ $name, $s->{'child'} ? $text{'sas_child'} : $text{'sas_ike'},
		      &ui_text_color(&html_escape($s->{'state'}), $col),
		      &fmt_age($s->{'age'}), $tin, $tout ]);
	}
push(@out, &ui_columns_table([ $text{'sas_hconn'}, $text{'sas_htype'},
			       $text{'sas_hstate'}, $text{'sas_hage'},
			       $text{'live_htin'}, $text{'live_htout'} ],
			      100, \@rows, undef, 0, undef, $text{'sas_none'}));

# --- one throughput chart per connection carrying traffic ---
# Every connection with a child SA gets a chart; svg_chart shows a "collecting" note
# until there are two samples to derive a rate from.
my @conns = sort keys %$traffic;
if (@conns) {
	push(@out, &ui_subheading($text{'live_charts'}));
	push(@out, &chart_legend()."<br>");
	foreach my $c (@conns) {
		my $rates = &throughput($samples->{$c} || []);
		push(@out, "<div style='display:inline-block;margin:6px 12px 6px 0;".
			   "vertical-align:top'>");
		push(@out, "<div style='font-weight:bold;font-size:12px'>".
			   &html_escape($c)."</div>");
		push(@out, &svg_chart($rates));
		push(@out, "</div>");
		}
	}

# --- charon log tail ---
if ($access{'logs'}) {
	push(@out, &ui_subheading($text{'live_log'}));
	push(@out, &charon_log_tail(40));
	}

return join("\n", @out);
}

# charon_log_tail(lines)
# Recent charon/ipsec log lines, read with the syslog module's own reader so log rotation
# and compression are handled for free. Returns an HTML <pre>, or an explanatory note.
sub charon_log_tail
{
my ($lines) = @_;
my $file = &charon_logfile();
if (!$file) {
	return "<p style='color:#888'>".&html_escape($text{'live_lognone'})."</p>";
	}
&foreign_require("proc", "proc-lib.pl");
# catter_command handles .gz/.xz/plain; tail the end; grep the daemon's own lines.
# The syslog module is optional -- fall back to a plain cat when it isn't installed.
my $cat;
if (&foreign_check("syslog")) {
	&foreign_require("syslog", "syslog-lib.pl");
	$cat = &syslog::catter_command($file);
	}
else {
	$cat = "cat ".quotemeta($file);
	}
my $cmd = "($cat) 2>/dev/null | grep -a -i -E 'charon|ipsec|swanctl|strongswan' | ".
	  "tail -n ".int($lines);
my $out = &backquote_command($cmd);
$out = $text{'live_logempty'} if ($out !~ /\S/);
return "<div style='max-height:260px;overflow:auto'><pre style='margin:0;font-size:12px'>".
       &html_escape($out)."</pre></div>".
       "<p style='font-size:11px;color:#888'>".
       &text('live_logfrom', "<tt>".&html_escape($file)."</tt>")."</p>";
}

# fmt_age(seconds) -- how long an SA has been up, at the precision that is useful.
#
# Two units, never more: for a tunnel that has been up eleven days, the seconds are noise.
# A dash rather than "0s" when the daemon did not report an age, so an unknown uptime does
# not read as one that just came up.
sub fmt_age
{
my ($n) = @_;
return "-" if (!defined($n));
my $d = int($n / 86400); $n -= $d * 86400;
my $h = int($n / 3600);  $n -= $h * 3600;
my $m = int($n / 60);
my $s = $n - $m * 60;
return $d ? "${d}d ${h}h" : $h ? "${h}h ${m}m" : $m ? "${m}m ${s}s" : "${s}s";
}

# fmt_bytes(n) -- 0 B .. 1.2 GB
sub fmt_bytes
{
my ($n) = @_;
$n ||= 0;
my @u = ('B', 'KB', 'MB', 'GB', 'TB');
my $i = 0;
while ($n >= 1024 && $i < $#u) { $n /= 1024; $i++; }
return ($i == 0 ? int($n) : sprintf("%.1f", $n))." ".$u[$i];
}

# fmt_rate(n) -- bytes/sec as B/s .. GB/s
sub fmt_rate
{
my ($n) = @_;
return &fmt_bytes($n)."/s";
}

1;
