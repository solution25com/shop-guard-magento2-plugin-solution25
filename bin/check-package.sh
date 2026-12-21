#!/usr/bin/env bash
#
# Fails when the module contains code that belongs on guard25 cloud: malware signatures, cloud rule files or a
# leaked-password source of its own. Everything a license adds runs on guard25 cloud, as in guard25 for WordPress,
# so the package anyone can install holds nothing that only a license check protects.
#
# Checks the module's files as they are now (tracked and new, not ignored), or with --head what Composer installs
# from the latest revision.
# Usage: bin/check-package.sh [--head]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$(mktemp -d)"
HITS="$(mktemp)"
trap 'rm -rf "$STAGE" "$HITS"' EXIT

if [ "${1:-}" = "--head" ]; then
	git -C "$ROOT" archive HEAD | tar -x -C "$STAGE"
else
	( cd "$ROOT" && git ls-files -z --cached --others --exclude-standard | while IFS= read -r -d '' file; do
		if [ -f "$file" ]; then
			mkdir -p "$STAGE/$(dirname "$file")"
			cp "$file" "$STAGE/$file"
		fi
	done )
fi

# Signature classes, names of built-in signatures and cloud rules, rule files, direct leaked-password lookups, and the
# security scan's own decision lists (trusted script hosts, guessable admin names), and the local file comparison
# (with magento2-base, and with the last scan), which live on guard25 cloud.
FORBIDDEN='class[[:space:]]+Signatures\b|TRUSTED_HOSTS|GUESSABLE_NAMES|api\.pwnedpasswords\.com|PHP\.(Eval|Exec|Shell|Callable)\.[A-Z]|"applies"[[:space:]]*:|php_eval_input|js_card_exfiltration|function[[:space:]]+(official|composerChanged)[[:space:]]*\('

# grep exits 0 when it finds something, 1 when it finds nothing and 2 or more when it could not search: only 1 passes.
status=0
grep -rEl --exclude=check-package.sh "$FORBIDDEN" "$STAGE" > "$HITS" || status=$?
if [ "$status" -eq 0 ]; then
	echo "check-package.sh: the package contains code that belongs on guard25 cloud:" >&2
	sed "s#^$STAGE/##" "$HITS" >&2
	exit 1
fi
if [ "$status" -ne 1 ]; then
	echo "check-package.sh: the search failed (grep exit status $status); the package was not checked" >&2
	exit "$status"
fi
echo "check-package.sh: no malware signatures or cloud rules in the package"
