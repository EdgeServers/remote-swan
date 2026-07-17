#!/usr/bin/perl
# test/roundtrip.pl -- Phase 3 gate for swanctl-parse-lib.pl
#
# Run:  perl test/roundtrip.pl
#
# The plan called for a byte-identical parse->serialize assertion. That is the wrong test:
# the parser intentionally does not model comments or blank lines as nodes, and it
# normalises "k=v" to "k = v", so a byte comparison would fail for purely cosmetic reasons
# while still missing the failures that actually matter. The two real risks are:
#
#   1. the parser silently MIS-READS a line (wrong nesting, skipped directive), and
#   2. the writer DESTROYS data (comments, ordering, unmodelled directives).
#
# So we test those directly:
#
#   A. COVERAGE   -- every meaningful line is claimed by exactly one node, and no line
#                    falls through to the 'unknown' bucket. Catches silent mis-parses.
#   B. STRUCTURE  -- serialize(parse(f)) == f, compared after normalising away exactly the
#                    things the parser deliberately drops (comments, blanks, = spacing).
#                    Catches structural loss: a dropped section, wrong nesting, lost value.
#   C. SPLICE     -- the production write path. Change one value via save_node() on a temp
#                    copy and assert EXACTLY ONE line differs. This is the guarantee that
#                    makes the module safe on a hand-tuned config.
#   D. FIXTURES   -- adversarial inputs the corpus does not contain.

use lib "/home/desktop/projects/remotSwan/test/lib";
use WebminCore;
our (%config, %text);
chdir("/home/desktop/projects/remotSwan");
do './swanctl-parse-lib.pl'; die $@ if $@;

my ($pass, $fail) = (0, 0);
# See the note in test/stroke.pl: a failing regex match in list context returns (),
# collapsing the args so the message lands in $c and a FAILING assertion PASSES.
sub ok   { my $m = pop; my $c = @_ ? $_[0] : 0;
           if($c){$pass++} else {$fail++; print "  FAIL: $m\n"}
           return $c ? 1 : 0; }
sub note { print "  $_[0]\n"; }

# ---------------------------------------------------------------- helpers

# Normalise a config file to the subset of information the parser claims to preserve.
sub normalize {
	my ($lines) = @_;
	my @out;
	foreach my $l (@$lines) {
		my $s = &sw_strip_comment($l);
		next if ($s !~ /\S/);          # blank / comment-only: parser drops these
		$s =~ s/^\s+|\s+$//g;          # indent is preserved but not compared here
		$s =~ s/\s*=\s*/ = /;          # k=v and k = v are the same setting
		$s =~ s/\s*\{/ {/;             # "name{" and "name {"
		push(@out, $s);
		}
	return \@out;
}

# Walk the tree and collect every (file,line) a node claims.
sub claimed {
	my ($nodes, $seen) = @_;
	foreach my $n (@$nodes) {
		$seen->{$n->{'file'}}->{$n->{'line'}}++;
		$seen->{$n->{'file'}}->{$n->{'eline'}}++ if ($n->{'section'});
		&claimed($n->{'members'}, $seen) if ($n->{'members'});
		}
}

sub count_unknown {
	my ($nodes) = @_;
	my $c = 0;
	foreach my $n (@$nodes) {
		$c++ if ($n->{'type'} eq 'unknown');
		$c += &count_unknown($n->{'members'}) if ($n->{'members'});
		}
	return $c;
}

# ---------------------------------------------------------------- corpus

# /etc/strongswan.conf and /etc/strongswan.d/** are written in the SAME grammar as
# swanctl.conf -- swanctl.conf(5) defers to strongswan.conf(5) for the file syntax. So
# this is a real, free, on-disk corpus we can gate the parser on before strongswan-swanctl
# is ever installed. The stock /etc/swanctl/swanctl.conf (569 lines, 568 of them comments)
# is included when present as a comment-density worst case.
my @corpus = ( "/etc/strongswan.conf",
	       glob("/etc/strongswan.d/*.conf"),
	       glob("/etc/strongswan.d/charon/*.conf") );
push(@corpus, "/etc/swanctl/swanctl.conf") if (-r "/etc/swanctl/swanctl.conf");
push(@corpus, "/tmp/rswan-recon/x-swanctl/etc/swanctl/swanctl.conf")
	if (-r "/tmp/rswan-recon/x-swanctl/etc/swanctl/swanctl.conf");
@corpus = grep { -f $_ } @corpus;

print "== A/B. Corpus: coverage + structure (".scalar(@corpus)." files) ==\n";
my $worst;
foreach my $f (@corpus) {
	# parse each file in isolation: don't follow includes, or every file would drag in
	# the whole tree and we'd test the same content repeatedly.
	my $lref = &read_file_lines($f, 1);
	my $pos = 0;
	my $tree = &sw_parse_block($lref, \$pos, $f, undef, {}, 0);

	# A. no line fell through to the unknown bucket
	my $unk = &count_unknown($tree);
	&ok($unk == 0, "$f: $unk unparsed line(s)");

	# A. the whole file was consumed (a mid-file bail would leave $pos short)
	&ok($pos >= scalar(@$lref), "$f: parser stopped at line $pos of ".scalar(@$lref));

	# B. structural round-trip
	my $orig = &normalize($lref);
	my $ser  = &normalize(&serialize_nodes($tree));
	my $same = (join("\n", @$orig) eq join("\n", @$ser));
	&ok($same, "$f: structure differs after round-trip");
	if (!$same && !$worst) {
		$worst = $f;
		for (my $i = 0; $i < @$orig || $i < @$ser; $i++) {
			my ($a,$b) = ($orig->[$i]//'', $ser->[$i]//'');
			next if ($a eq $b);
			note("first diff at line $i:");
			note("  orig: '$a'");
			note("  ser : '$b'");
			last;
			}
		}
	}

# ---------------------------------------------------------------- fixtures

print "== D. Adversarial fixtures ==\n";
my $fx = "/tmp/rswan-fx";
mkdir($fx);
sub fixture { my ($n,$c)=@_; my $p="$fx/$n"; open(my $h,">",$p); print $h $c; close($h); return $p; }
sub parse1 { my ($p)=@_; my $l=&read_file_lines($p,1); my $i=0;
             return &sw_parse_block($l,\$i,$p,undef,{},0); }

# section names containing '-', which really do occur (bypass-lan, eap-mschapv2, ...)
# and which dovecot's [a-z0-9_]+ regex would reject outright.
my $t = &parse1(&fixture("hyphen.conf", "connections {\n\tnet-net {\n\t\tlocal-1 {\n\t\t\tauth = psk\n\t\t}\n\t}\n}\n"));
&ok(&node_value($t, 'connections','net-net','local-1','auth') eq 'psk',
    "hyphenated section names (net-net / local-1) not parsed");

# ':' references -- the feature the plan wrongly said swanctl did not have
$t = &parse1(&fixture("refs.conf", "connections {\n\tconn-a : conn-defaults, eap-defaults {\n\t\tversion = 2\n\t}\n}\n"));
my $ca = &find_node($t, 'connections', 'conn-a');
&ok($ca && $ca->{'refs'} && scalar(@{$ca->{'refs'}}) == 2, "':' references not captured");
&ok($ca->{'refs'}->[0] eq 'conn-defaults' && $ca->{'refs'}->[1] eq 'eap-defaults',
    "reference list wrong: ".join("|", @{$ca->{'refs'}||[]}));

# a dotted absname reference (conn-c : connections.conn-a) -- '.' is the path separator,
# and must NOT be swallowed into the section name
$t = &parse1(&fixture("dotref.conf", "connections {\n\tconn-c : connections.conn-a {\n\t\tversion = 2\n\t}\n}\n"));
my $cc = &find_node($t, 'connections', 'conn-c');
&ok($cc && $cc->{'refs'}->[0] eq 'connections.conn-a', "dotted absname reference broken");

# '#' inside a quoted value must NOT start a comment (dovecot gets this wrong)
$t = &parse1(&fixture("hash.conf", "secrets {\n\tike-a {\n\t\tsecret = \"pa#ss word\"\n\t}\n}\n"));
&ok(&node_value($t,'secrets','ike-a','secret') eq '"pa#ss word"',
    "'#' inside quotes truncated the value: got '".(&node_value($t,'secrets','ike-a','secret')//'undef')."'");

# empty value -- legal, and meaningful: it CLEARS an inherited value
$t = &parse1(&fixture("empty.conf", "connections {\n\ta {\n\t\tproposals =\n\t}\n}\n"));
&ok(defined(&node_value($t,'connections','a','proposals')) &&
    &node_value($t,'connections','a','proposals') eq '',
    "empty assignment (clears inherited value) not preserved");

# value containing commas and spaces, unquoted
$t = &parse1(&fixture("commas.conf", "connections {\n\ta {\n\t\tproposals = aes256-sha256-modp2048, aes128-sha1-modp1024\n\t}\n}\n"));
&ok(&node_value($t,'connections','a','proposals') eq 'aes256-sha256-modp2048, aes128-sha1-modp1024',
    "comma/space value mangled");

# Inline braces -- absent from the corpus (comments only) but legal, and real swanctl
# configs use the compact "local-1 { auth = pubkey }" form.
#
# This assertion originally only checked the NODE EXISTED, and passed while the parser
# was gluing the closing brace onto the value ("foo/*.conf }"). Assert the value.
$t = &parse1(&fixture("inline.conf", "charon {\n\tplugins { include foo/*.conf }\n}\n"));
my $pl = &find_node($t,'charon','plugins');
&ok($pl, "inline brace section not parsed");
my ($inc) = grep { $_->{'type'} eq 'include' } @{$pl->{'members'}||[]};
&ok($inc, "include inside an inline-brace section not found");
&ok($inc && $inc->{'value'} eq 'foo/*.conf',
    "inline '}' glued onto the include value: got '".($inc?$inc->{'value'}:'?')."'");

# the compact single-line auth-round form
$t = &parse1(&fixture("inline2.conf", "connections {\n\ta {\n\t\tlocal-1 { auth = pubkey }\n\t\tremote-1 { auth = eap-mschapv2 }\n\t}\n}\n"));
&ok(&node_value($t,'connections','a','local-1','auth') eq 'pubkey',
    "inline '}' glued onto value: got '".(&node_value($t,'connections','a','local-1','auth')//'undef')."'");
&ok(&node_value($t,'connections','a','remote-1','auth') eq 'eap-mschapv2',
    "second inline section broken");

# empty inline section
$t = &parse1(&fixture("inline3.conf", "connections {\n\ta { }\n}\n"));
&ok(&find_node($t,'connections','a'), "empty inline section 'a { }' not parsed");

# opened inline, closed on a later line
$t = &parse1(&fixture("inline4.conf", "connections {\n\ta { version = 2\n\t\tlocal_addrs = 1.1.1.1\n\t}\n}\n"));
&ok(&node_value($t,'connections','a','version') eq '2',
    "inline-opened section: first setting lost");
&ok(&node_value($t,'connections','a','local_addrs') eq '1.1.1.1',
    "inline-opened section: continuation lines lost");

# no trailing newline
$t = &parse1(&fixture("nonl.conf", "connections {\n\ta {\n\t\tversion = 2\n\t}\n}"));
&ok(&node_value($t,'connections','a','version') eq '2', "file without trailing newline");

# CRLF
$t = &parse1(&fixture("crlf.conf", "connections {\r\n\ta {\r\n\t\tversion = 2\r\n\t}\r\n}\r\n"));
&ok(&node_value($t,'connections','a','version') eq '2',
    "CRLF line endings: got '".(&node_value($t,'connections','a','version')//'undef')."'");

# deep nesting, the real swanctl shape
$t = &parse1(&fixture("deep.conf", "connections {\n\tnet-net {\n\t\tchildren {\n\t\t\tnet-net {\n\t\t\t\tesp_proposals = aes256\n\t\t\t}\n\t\t}\n\t}\n}\n"));
&ok(&node_value($t,'connections','net-net','children','net-net','esp_proposals') eq 'aes256',
    "4-deep nesting broken");

# identically-named siblings at different depths: find_node must disambiguate by PATH.
# 'net-net' appears as both a connection and a child of that connection above.
my $conn = &find_node($t, 'connections','net-net');
my $child = &find_node($t, 'connections','net-net','children','net-net');
&ok($conn && $child && $conn ne $child, "find_node cannot disambiguate same-named nodes");

# ---------------------------------------------------------------- splice

print "== C. Production write path (splice) ==\n";
my $src = "/etc/strongswan.conf";
my $tmp = "$fx/splice.conf";
system("cp", $src, $tmp);
{
	my $l = &read_file_lines($tmp, 1); my $i = 0;
	my $tree = &sw_parse_block($l, \$i, $tmp, undef, {}, 0);
	my $n = &find_node($tree, 'charon', 'load_modular');
	if (!$n) { &ok(0, "could not find charon/load_modular in $src to splice"); }
	else {
		$n->{'value'} = 'no';
		&save_node($n);
		my $diff = `diff $src $tmp 2>&1`;
		my @changed = grep { /^[<>]/ } split(/\n/, $diff);
		&ok(scalar(@changed) == 2, "expected exactly 1 changed line (2 diff rows), got ".
					   scalar(@changed).":\n$diff");
		&ok($diff =~ /load_modular = no/, "spliced value not written");
		# the whole point: everything else is untouched
		my $o = &read_file_lines($src, 1); my $t2 = &read_file_lines($tmp, 1);
		&ok(scalar(@$o) == scalar(@$t2), "line COUNT changed: ".scalar(@$o)." -> ".scalar(@$t2));
		my $comments_before = grep { /^\s*#/ } @$o;
		my $comments_after  = grep { /^\s*#/ } @$t2;
		&ok($comments_before == $comments_after,
		    "COMMENTS LOST: $comments_before -> $comments_after");
		&ok($t2->[0] =~ /strongswan\.conf - strongSwan configuration file/,
		    "header comment destroyed");
		}
}

# trailing comment on an edited line must survive
{
	my $p = &fixture("tcomment.conf", "connections {\n\ta {\n\t\tversion = 2\t# keep me\n\t}\n}\n");
	my $l = &read_file_lines($p,1); my $i=0;
	my $tree = &sw_parse_block($l,\$i,$p,undef,{},0);
	my $n = &find_node($tree,'connections','a','version');
	$n->{'value'} = '1';
	&save_node($n);
	my $after = &read_file_lines($p,1);
	&ok($after->[2] =~ /version = 1/ && $after->[2] =~ /# keep me/,
	    "trailing comment lost on edit: '".$after->[2]."'");
}

print "\n== $pass passed, $fail failed ==\n";
exit($fail ? 1 : 0);
