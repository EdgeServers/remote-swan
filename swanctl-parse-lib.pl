# swanctl-parse-lib.pl
# Parser and writer for strongSwan's generic nested-brace config format.
#
# This file knows NOTHING about tunnels, connections or IPsec. It is a pure syntax layer,
# used for both swanctl.conf and strongswan.conf -- swanctl.conf(5) explicitly defers to
# strongswan.conf(5) for "a description of the basic file syntax", so they are the same
# grammar. That is what makes /etc/strongswan.d/**/*.conf a valid test corpus.
#
# Grammar, per strongswan.conf(5) SYNTAX:
#
#     settings := (section|keyvalue)*
#     section  := name { settings }
#     keyvalue := key = value\n
#     section  := name : references { settings }        # inheritance
#     references := absname[, absname]*
#     absname    := name[.name]*
#
#   - Values must be terminated by a newline (value runs to EOL).
#   - Comments use '#'.
#   - Indentation is optional; tabs or spaces.
#   - Section names and keys may contain any printable character EXCEPT:
#         . , : { } = " # \n \t space
#
# Note what that char rule implies, because it is easy to get wrong:
#   * '.' is NOT a name character -- it is the path separator in references (absname).
#   * The set is defined by EXCLUSION, so '/', '@', '*', '+', '%' etc. are all legal in a
#     name. An allow-list like [A-Za-z0-9_.-] is wrong in both directions: it permits '.'
#     which is illegal, and rejects legal characters.
#
# Deliberately NOT implemented:
#   * Backslash line-continuation. strongswan.conf(5) documents no such thing, and there
#     are zero instances across the whole /etc/strongswan.d corpus. Not implemented on
#     speculation; add it if a real config ever needs it.
#   * ${var} expansion. strongSwan does not do this at parse time, and dovecot-lib.pl's
#     equivalent feature would corrupt real values like ${sysconfdir}/ipsec.secrets.
#     Values are kept verbatim, always.
#   * Static resolution of ':' references. strongswan.conf(5): "References are evaluated
#     dynamically at runtime, so referring to sections later in the config file or included
#     via other files is no problem." Resolving them at parse time would be wrong.
#
# The node shape:
#   { 'name'    => 'connections',
#     'value'   => '',              # unused for sections; the value for settings
#     'section' => 1,               # 1 = section, 0 = key/value setting
#     'refs'    => [ 'conn-defaults', 'eap-defaults' ],   # from  name : a, b {
#     'members' => [ <node>, ... ], # child nodes, sections only
#     'parent'  => <node> | undef,
#     'path'    => [ 'connections', 'net-net' ],          # full path from root
#     'line'    => 12,              # 0-based first line, in 'file'
#     'eline'   => 40,              # 0-based last line (the closing brace, for sections)
#     'file'    => '/etc/swanctl/swanctl.conf',
#     'indent'  => "\t\t",          # verbatim leading whitespace, preserved on rewrite
#     'type'    => 'include',       # only for include directives
#   }

# Name/key character class, straight from strongswan.conf(5)'s exclusion list.
# \s covers space, \t and \n.
$sw_name_re = qr/[^.,:{}="#\s]+/;

# parse_swanctl(file, [&parent], [&seenfiles])
# Returns an arrayref of top-level nodes. Follows include directives.
sub parse_swanctl
{
my ($file, $parent, $seen) = @_;
$seen ||= { };
# Guard against include cycles -- include globs are user-controlled.
return [ ] if ($seen->{$file}++);
my $lref = &read_file_lines($file, 1);
my $pos = 0;
my $rv = &sw_parse_block($lref, \$pos, $file, $parent, $seen, 0);
return $rv;
}

# sw_parse_block(&lines, \$pos, file, &parent, &seen, depth)
# Recursive-descent over one brace level. Advances $$pos past the closing brace.
sub sw_parse_block
{
my ($lref, $pos, $file, $parent, $seen, $depth) = @_;
my @rv;
while ($$pos < scalar(@$lref)) {
	my $line = $lref->[$$pos];
	my $stripped = &sw_strip_comment($line);

	# Blank / comment-only line
	if ($stripped !~ /\S/) {
		$$pos++;
		next;
		}

	# Closing brace ends this block. Do not consume it at depth 0 -- a stray '}' there
	# is malformed, and swallowing it would silently corrupt the file on rewrite.
	if ($stripped =~ /^\s*\}/) {
		last;
		}

	my ($indent) = $line =~ /^(\s*)/;

	# include <glob>
	if ($stripped =~ /^\s*include\s+(\S.*?)\s*$/) {
		my $glob = $1;
		my $node = { 'name' => 'include', 'type' => 'include', 'value' => $glob,
			     'section' => 0, 'parent' => $parent, 'file' => $file,
			     'line' => $$pos, 'eline' => $$pos, 'indent' => $indent,
			     'path' => [ @{$parent ? $parent->{'path'} : []}, 'include' ] };
		# Relative include paths resolve against the directory of the file
		# containing the include statement (strongswan.conf(5)).
		my $g = $glob;
		if ($g !~ m{^/}) {
			my $dir = $file; $dir =~ s{/[^/]*$}{};
			$g = "$dir/$g";
			}
		my @inc;
		foreach my $m (glob($g)) {
			next if (!-f $m);
			push(@inc, @{&parse_swanctl($m, $parent, $seen)});
			}
		$node->{'included'} = \@inc;
		push(@rv, $node);
		$$pos++;
		next;
		}

	# Section:  name {           |  name : ref1, ref2 {
	if ($stripped =~ /^\s*($sw_name_re)\s*(?::\s*([^{]*?)\s*)?\{\s*(.*)$/) {
		my ($name, $refs, $rest) = ($1, $2, $3);
		my $startline = $$pos;
		my $node = { 'name' => $name, 'value' => '', 'section' => 1,
			     'parent' => $parent, 'file' => $file, 'line' => $startline,
			     'indent' => $indent, 'members' => [ ],
			     'refs' => $refs ne '' ? [ split(/\s*,\s*/, $refs) ] : undef,
			     'path' => [ @{$parent ? $parent->{'path'} : []}, $name ] };
		$$pos++;
		# Content on the same line as the opening brace: "name { }",
		# "name { k = v }", or "name { k = v" continuing below.
		if ($rest =~ /\S/) {
			my $inner = $rest;
			# A '}' at the end of this line closes THIS section. It must be
			# removed before the remainder is parsed, or it ends up glued to
			# the last value -- "auth = pubkey }" instead of "auth = pubkey".
			my $closed = ($inner =~ s/\s*\}\s*$//) ? 1 : 0;
			if ($inner =~ /\S/) {
				# Re-feed the remainder as a one-line pseudo-block.
				my @extra = ($inner);
				my $sub = 0;
				$node->{'members'} = &sw_parse_block(\@extra, \$sub, $file,
								     $node, $seen,
								     $depth+1);
				$_->{'line'} = $_->{'eline'} = $startline
					foreach (@{$node->{'members'}});
				}
			$node->{'eline'} = $startline;
			if ($closed) {
				# Section opened AND closed on one line -- an inline-brace
				# section. Flagged so the writer can expand it to multi-line
				# before adding or editing members: those members share the
				# physical line with the braces, and a line-based splice cannot
				# touch one without destroying the other.
				$node->{'inline'} = 1;
				}
			else {
				# Opened inline but not closed -- the body continues on the
				# following lines.
				my $more = &sw_parse_block($lref, $pos, $file, $node,
							   $seen, $depth+1);
				push(@{$node->{'members'}}, @$more);
				$node->{'eline'} = $$pos;
				$$pos++;
				}
			push(@rv, $node);
			next;
			}
		$node->{'members'} = &sw_parse_block($lref, $pos, $file, $node,
						     $seen, $depth+1);
		# $$pos now sits on the closing brace (or EOF if truncated)
		$node->{'eline'} = $$pos;
		$$pos++;
		push(@rv, $node);
		next;
		}

	# Setting:  key = value      (value runs to EOL, may be empty)
	if ($stripped =~ /^\s*($sw_name_re)\s*=\s*(.*?)\s*$/) {
		my ($key, $val) = ($1, $2);
		push(@rv, { 'name' => $key, 'value' => $val, 'section' => 0,
			    'parent' => $parent, 'file' => $file,
			    'line' => $$pos, 'eline' => $$pos, 'indent' => $indent,
			    'path' => [ @{$parent ? $parent->{'path'} : []}, $key ] });
		$$pos++;
		next;
		}

	# Unrecognised. Keep it as an opaque node so a rewrite cannot lose it.
	push(@rv, { 'name' => undef, 'value' => $stripped, 'section' => 0,
		    'type' => 'unknown', 'parent' => $parent, 'file' => $file,
		    'line' => $$pos, 'eline' => $$pos, 'indent' => $indent,
		    'path' => [ @{$parent ? $parent->{'path'} : []} ] });
	$$pos++;
	}
return \@rv;
}

# sw_strip_comment(line)
# Removes a trailing # comment, but NOT one inside a double-quoted value.
# dovecot-lib.pl gets this wrong; we must not.
sub sw_strip_comment
{
my ($line) = @_;
my $out = '';
my $inq = 0;
foreach my $c (split(//, $line)) {
	if ($c eq '"') { $inq = !$inq; }
	elsif ($c eq '#' && !$inq) { last; }
	$out .= $c;
	}
return $out;
}

# find_node(&nodes, @path)
# Finds a node by its FULL path, unambiguously. This is why nodes carry a path: swanctl
# nests 3-4 deep with many identically-named siblings ('local-1' and 'children' appear
# under every connection), so a flat find-by-name would be hopelessly ambiguous.
sub find_node
{
my ($nodes, @path) = @_;
my $cur = $nodes;
my $found;
foreach my $p (@path) {
	$found = undef;
	foreach my $n (@$cur) {
		if (defined($n->{'name'}) && $n->{'name'} eq $p) { $found = $n; last; }
		}
	return undef if (!$found);
	$cur = $found->{'members'} || [ ];
	}
return $found;
}

# find_nodes(&nodes, name)
# All immediate children with the given name.
sub find_nodes
{
my ($nodes, $name) = @_;
return grep { defined($_->{'name'}) && $_->{'name'} eq $name } @$nodes;
}

# node_value(&nodes, @path)
# Convenience: the value of a setting at a path, or undef.
sub node_value
{
my ($nodes, @path) = @_;
my $n = &find_node($nodes, @path);
return $n && !$n->{'section'} ? $n->{'value'} : undef;
}

# sw_header_line(&node)
# Renders a section's opening line, preserving indent and reference syntax.
sub sw_header_line
{
my ($n) = @_;
my $r = $n->{'refs'} && @{$n->{'refs'}}
	  ? " : ".join(", ", @{$n->{'refs'}}) : "";
return $n->{'indent'}.$n->{'name'}.$r." {";
}

# sw_setting_line(&node)
sub sw_setting_line
{
my ($n) = @_;
return $n->{'indent'}.$n->{'name'}." = ".$n->{'value'};
}

# save_node(&node)
# Rewrites a single setting's line IN PLACE. Never regenerates the file: everything we do
# not model stays byte-identical on disk, including comments and ordering.
sub save_node
{
my ($n) = @_;
$n->{'section'} && &error("save_node called on a section");
my $lref = &read_file_lines($n->{'file'});
my $new = &sw_setting_line($n);
# Preserve any trailing comment that was on the line.
my $old = $lref->[$n->{'line'}];
my $stripped = &sw_strip_comment($old);
if (length($stripped) < length($old)) {
	$new .= substr($old, length($stripped));
	}
$lref->[$n->{'line'}] = $new;
&flush_file_lines($n->{'file'});
}

# delete_node(&node)
# Removes a node's lines and renumbers every later node in the same file.
sub delete_node
{
my ($n, $root) = @_;
my $lref = &read_file_lines($n->{'file'});
my $count = $n->{'eline'} - $n->{'line'} + 1;
splice(@$lref, $n->{'line'}, $count);
&flush_file_lines($n->{'file'});
&renumber($root, $n->{'file'}, $n->{'line'}, -$count) if ($root);
}

# sw_child_indent(&parent)
# The indentation a NEW member of this parent should use.
#
# Not simply parent+"\t". This module's whole promise is that it does not reshape a file
# it did not write, and a config indented with four spaces sprouting tab-indented lines
# because remotSwan added something breaks that in spirit even though the grammar does not
# care (strongswan.conf(5): "Indentation is optional, you may use tabs or spaces").
#
# So: copy an existing sibling if there is one, otherwise infer one level from how the
# parent itself is indented relative to ITS parent, and only fall back to a tab when the
# file gives nothing to copy.
sub sw_child_indent
{
my ($parent) = @_;
return "\t" if (!$parent);
foreach my $m (@{$parent->{'members'} || []}) {
	return $m->{'indent'} if (defined($m->{'indent'}) && $m->{'indent'} ne '');
	}
my $gp = $parent->{'parent'};
if ($gp && defined($gp->{'indent'}) && defined($parent->{'indent'}) &&
    length($parent->{'indent'}) > length($gp->{'indent'}) &&
    index($parent->{'indent'}, $gp->{'indent'}) == 0) {
	my $unit = substr($parent->{'indent'}, length($gp->{'indent'}));
	return $parent->{'indent'}.$unit;
	}
return (defined($parent->{'indent'}) ? $parent->{'indent'} : "")."\t";
}

# sw_deinline(&section)
# Rewrite every inline-brace section within this section's subtree (itself included) to
# multi-line form, so the line-based writer can add and edit their members.
#
# An inline section -- "name { auth = psk }" all on one line -- puts its member on the
# same physical line as the braces. save_node / create_node / delete_node splice whole
# lines, so editing that member destroys the braces and adding one lands it outside them.
# Expanding to
#     name {
#         auth = psk
#     }
# first makes every member its own line, and the normal splice logic just works.
#
# Fixpoint: expand one section, re-parse (so line numbers are fresh), repeat. This
# naturally handles the rare nested case "a { b { c = d } }", where expanding the outer
# exposes an inner inline that the next pass picks up. Returns 1 if anything was expanded.
#
# Only ever called when a real change is about to be written (see the swanctl save
# functions), so a no-op save never reformats a file.
sub sw_deinline
{
my ($sect) = @_;
my @path = @{$sect->{'path'}};
my $file = $sect->{'file'};
my $changed = 0;
for (my $guard = 0; $guard < 1000; $guard++) {
	my $tree = &parse_swanctl($file);
	my $s = &find_node($tree, @path);
	last if (!$s);
	my $n = &sw_first_inline([ $s ]);
	last if (!$n);
	&sw_expand_one($n);
	$changed = 1;
	}
return $changed;
}

# sw_first_inline(&nodes)
# Depth-first, the first inline section in the forest, or undef.
sub sw_first_inline
{
my ($nodes) = @_;
foreach my $n (@$nodes) {
	next if (!$n->{'section'});
	return $n if ($n->{'inline'});
	my $d = &sw_first_inline($n->{'members'});
	return $d if ($d);
	}
return undef;
}

# sw_expand_one(&node)
# Rewrite one inline section's single line into header / body / close, preserving indent,
# any ": references", and the file's own indent unit.
sub sw_expand_one
{
my ($n) = @_;
my $lref = &read_file_lines($n->{'file'});
my $line = $lref->[$n->{'line'}];
# indent | header (name, maybe ": refs") | inner body | close
$line =~ /^(\s*)(\S.*?)\s*\{\s*(.*?)\s*\}\s*$/ or return 0;
my ($ind, $head, $inner) = ($1, $2, $3);

# Members sit one indent unit deeper than the header. Infer the unit from how this
# section is itself indented relative to its parent, so the expansion matches the file's
# existing style (tabs vs spaces) rather than guessing.
my $pind = $n->{'parent'} ? ($n->{'parent'}->{'indent'} // '') : '';
my $unit = (length($ind) > length($pind) && index($ind, $pind) == 0)
	     ? substr($ind, length($pind)) : "\t";

my @out = ($ind.$head." {");
# The inner body is at most one setting or one nested section (a value runs to newline,
# so two settings cannot share a line). A nested inline stays inline on its own line and
# the fixpoint loop expands it next pass.
push(@out, $ind.$unit.$inner) if ($inner =~ /\S/);
push(@out, $ind."}");

splice(@$lref, $n->{'line'}, 1, @out);
&flush_file_lines($n->{'file'});
return 1;
}

# create_node(&parent, &node, &root)
# Inserts a new node just before the parent's closing brace.
#
# The new node MUST come out of this with real line numbers. It did not, originally, and
# the consequence was not a crash but silent corruption: creating a section and then
# adding a setting to it used the section's undef 'eline' as the splice offset, so the
# setting landed at line 0 -- the top of the file, outside every brace. The file was
# written, exit status 0, contents garbage.
sub create_node
{
my ($parent, $n, $root) = @_;
my $file = $parent ? $parent->{'file'} : $n->{'file'};
my $lref = &read_file_lines($file);
my @lines = $n->{'section'} ? ( &sw_header_line($n), $n->{'indent'}."}" )
			    : ( &sw_setting_line($n) );
defined($parent->{'eline'}) || !$parent
	|| &error("create_node: parent '".$parent->{'name'}."' has no eline");
my $at = $parent ? $parent->{'eline'} : scalar(@$lref);
splice(@$lref, $at, 0, @lines);
&flush_file_lines($file);
# Renumber BEFORE stamping the new node, so the shift does not move it too.
&renumber($root, $file, $at, scalar(@lines)) if ($root);
$n->{'file'} = $file;
$n->{'line'} = $at;
$n->{'eline'} = $at + scalar(@lines) - 1;
return $n;
}

# renumber(&nodes, file, from, delta)
# Shifts line/eline of every node at or after 'from' in 'file'. Same algorithm as
# dovecot-lib.pl:407, but walks a real parent/child tree rather than a flat list.
sub renumber
{
my ($nodes, $file, $from, $delta) = @_;
foreach my $n (@$nodes) {
	if ($n->{'file'} eq $file) {
		$n->{'line'}  += $delta if ($n->{'line'}  >= $from);
		$n->{'eline'} += $delta if ($n->{'eline'} >= $from);
		}
	&renumber($n->{'members'}, $file, $from, $delta) if ($n->{'members'});
	}
}

# serialize_nodes(&nodes)
# Renders a parse tree back to text. USED ONLY BY TESTS -- production writes go through
# save_node/create_node/delete_node so that comments and unmodelled directives survive.
# A round-trip of parse->serialize is lossy by construction (it drops comments), so the
# real fidelity test is parse->splice->diff, not this.
sub serialize_nodes
{
my ($nodes, $out) = @_;
$out ||= [ ];
foreach my $n (@$nodes) {
	if ($n->{'type'} eq 'include') {
		push(@$out, $n->{'indent'}."include ".$n->{'value'});
		}
	elsif ($n->{'type'} eq 'unknown') {
		push(@$out, $n->{'indent'}.$n->{'value'});
		}
	elsif ($n->{'section'}) {
		push(@$out, &sw_header_line($n));
		&serialize_nodes($n->{'members'}, $out);
		push(@$out, $n->{'indent'}."}");
		}
	else {
		push(@$out, &sw_setting_line($n));
		}
	}
return $out;
}

1;
