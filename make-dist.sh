#!/bin/bash
# make-dist.sh -- (re)build the deployable Webmin package into dist/.
#
#   bash make-dist.sh
#
# Produces dist/<name>-<version>.wbm.gz -- a gzipped tar with the module directory at the
# top level, exactly the shape Webmin's installer (install_webmin_module, gunzip -c | tar)
# expects. Name and version come from module.info, so the filename tracks the module.
#
# Exclusions are driven by the module's own EXCLUDE file (the same list create-module.pl
# honours), plus .git and dist itself. README.md deliberately SHIPS -- it is module docs.
#
# Needs no root. Runs entirely in a temp staging dir; nothing outside dist/ is touched.

set -euo pipefail
cd "$(dirname "$0")"

NAME=$(sed -n 's/^name=//p' module.info | tr 'A-Z' 'a-z')   # remotSwan -> remotswan
VER=$(sed -n 's/^version=//p' module.info)
[ -n "$NAME" ] && [ -n "$VER" ] || { echo "cannot read name/version from module.info" >&2; exit 1; }
OUT="dist/${NAME}-${VER}.wbm.gz"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

# Copy the working tree into <stage>/<name>, skipping the heavy/irrelevant roots up front.
mkdir -p "$STAGE/$NAME"
tar -cf - --exclude=./.git --exclude=./dist . | tar -xf - -C "$STAGE/$NAME"

# Apply the module's EXCLUDE list (create-module.pl does exactly this: cat EXCLUDE | xargs
# rm -rf), then drop EXCLUDE and this build script -- neither is module content.
if [ -f "$STAGE/$NAME/EXCLUDE" ]; then
	while read -r p; do
		[ -n "$p" ] && rm -rf "${STAGE:?}/$NAME/$p"
	done < "$STAGE/$NAME/EXCLUDE"
	rm -f "$STAGE/$NAME/EXCLUDE"
fi
rm -f "$STAGE/$NAME/make-dist.sh"

# CGIs and Perl libs must be executable, as create-module.pl leaves them.
chmod +x "$STAGE/$NAME"/*.cgi "$STAGE/$NAME"/*.pl 2>/dev/null || true

mkdir -p dist
rm -f "$OUT"
tar -C "$STAGE" -czf "$OUT" "$NAME"

# ---- verify what we just produced, rather than trust it ----
# List the archive ONCE into a variable and grep that. Piping `tar | grep -q` trips
# `set -o pipefail`: grep -q exits on the first match, tar then dies with SIGPIPE, and the
# pipeline reports failure even though the match succeeded.
manifest=$(tar tzf "$OUT")
fail=0
[ "$(head -c2 "$OUT" | od -An -tx1 | tr -d ' ')" = "1f8b" ] || { echo "  NOT gzip"; fail=1; }
[ "$(printf '%s\n' "$manifest" | head -1)" = "$NAME/" ] || { echo "  top-level dir is not $NAME/"; fail=1; }
printf '%s\n' "$manifest" | grep -q "^$NAME/module.info$" || { echo "  module.info missing"; fail=1; }
leak=$(printf '%s\n' "$manifest" | grep -cE "^$NAME/(test/|sample|\.git|EXCLUDE$|NOTES\.md$|make-dist\.sh$)" || true)
[ "$leak" -eq 0 ] || { echo "  LEAK: $leak dev/confidential entries shipped"; fail=1; }

echo "built $OUT"
echo "  $(stat -c%s "$OUT") bytes, $(tar tzf "$OUT" | grep -c . ) entries"
echo "  desc: $(tar xzOf "$OUT" "$NAME/module.info" | sed -n 's/^desc=//p')"
[ $fail -eq 0 ] && echo "  package valid" || { echo "  PACKAGE INVALID"; exit 1; }
