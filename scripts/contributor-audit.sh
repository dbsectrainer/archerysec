#!/usr/bin/env bash
# Inventory of commit authors, to learn who holds copyright before any
# relicensing or contribution-terms decision (docs/adr/0007-contribution-terms.md).
#
# Prints author name, commit count and e-mail *domain* only (not full addresses).
# Output stays on your terminal; do not commit it.
set -euo pipefail

echo "Commits per author (all branches):"
git shortlog -sn --all --no-merges | head -40

echo
echo "Distinct authors: $(git log --all --no-merges --format='%aE' | sort -u | wc -l | tr -d ' ')"
echo "Total non-merge commits: $(git rev-list --all --no-merges --count)"

echo
echo "Author e-mail domains (commit counts):"
git log --all --no-merges --format='%aE' | awk -F@ 'NF==2{print tolower($2)}' | sort | uniq -c | sort -rn | head -15

echo
echo "Authors with a single commit (hardest to re-contact for consent):"
git shortlog -sn --all --no-merges | awk '$1==1' | wc -l | tr -d ' '
