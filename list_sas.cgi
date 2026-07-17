#!/usr/bin/perl
# list_sas.cgi
# The live connections page: security associations with live in/out traffic, a throughput
# chart per connection, and the charon log.
#
# Refresh is MANUAL and PARTIAL. There is no <meta refresh>; a button fetches
# live_panel.cgi and replaces just the live section, so the rest of the page (and your
# scroll position) stay put. Each fetch records a traffic sample, so refreshing advances
# the charts. With JavaScript off, the button is a plain link that reloads the page.

require './remotswan-lib.pl';
do './traffic-lib.pl';
&ReadParse();
$access{'tunnels'} || &error($text{'edit_ecannot'});

&ui_print_header(undef, $text{'sas_title'}, "", "list_sas", 1, 0, 0, undef);

if (!&is_running()) {
	print &ui_alert_box($text{'sas_stopped'}, 'warn');
	&ui_print_footer("", $text{'index_return'});
	exit;
	}

# Manual refresh control. The <noscript> fallback is a real link to this page.
print "<div style='margin-bottom:8px'>";
print "<button type='button' id='rswan-refresh' onclick='rswanRefresh()'>".
      &html_escape($text{'live_refresh'})."</button> ";
print "<span id='rswan-updated' style='font-size:12px;color:#888'></span>";
print "<noscript> &mdash; <a href='list_sas.cgi'>".&html_escape($text{'live_refresh'}).
      "</a></noscript>";
print "</div>\n";

# The live section, rendered inline on first load so the page is useful without JS, then
# swapped in place by the fetch below.
print "<div id='rswan-live'>\n";
print &live_panel_html();
print "</div>\n";

# Fetch-and-replace: no framework helper exists under the theme, so this is a small
# self-contained script. It targets live_panel.cgi (a bare fragment) and replaces only
# the #rswan-live contents.
my $prefix = &get_webprefix();
print <<"EOF";
<script type="text/javascript">
function rswanRefresh() {
    var btn = document.getElementById('rswan-refresh');
    var live = document.getElementById('rswan-live');
    if (!live) return;
    if (btn) { btn.disabled = true; }
    fetch('$prefix/remotswan/live_panel.cgi', { credentials: 'same-origin' })
        .then(function(r) { return r.text(); })
        .then(function(html) {
            live.innerHTML = html;
            var u = document.getElementById('rswan-updated');
            if (u) {
                var d = new Date();
                u.textContent = '$text{'live_updated'} ' +
                    d.toTimeString().substring(0,8);
            }
        })
        .catch(function() {
            var u = document.getElementById('rswan-updated');
            if (u) { u.textContent = '$text{'live_reffail'}'; }
        })
        .finally(function() { if (btn) { btn.disabled = false; } });
}
</script>
EOF

&ui_print_footer("", $text{'index_return'});
