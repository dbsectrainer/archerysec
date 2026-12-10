#!/usr/bin/env bash
# Create the labels and milestones described in docs/roadmap/labels-and-milestones.md.
#
# Idempotent: labels are created with --force (updated if they exist) and a
# milestone is only created when no milestone with that title exists.
#
#   scripts/github-bootstrap.sh --dry-run                 # print what would run
#   scripts/github-bootstrap.sh                           # apply to the origin repo
#   scripts/github-bootstrap.sh -R owner/repo             # apply to another repo
#   scripts/github-bootstrap.sh --enable-issues --enable-private-reporting
#
# --enable-issues and --enable-private-reporting change repository settings and
# are therefore opt-in. Requires an authenticated `gh` with admin rights.
set -euo pipefail

REPO=""
DRY_RUN=0
ENABLE_ISSUES=0
ENABLE_PVR=0

while [ $# -gt 0 ]; do
  case "$1" in
    -R | --repo) REPO="${2:?missing owner/repo after $1}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --enable-issues) ENABLE_ISSUES=1; shift ;;
    --enable-private-reporting) ENABLE_PVR=1; shift ;;
    -h | --help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$REPO" ]; then
  REPO="$(git remote get-url origin | sed -E 's#(git@github.com:|https://github.com/)##; s#\.git$##')"
fi
case "$REPO" in
  */*) ;;
  *) echo "could not determine owner/repo; pass -R owner/repo" >&2; exit 2 ;;
esac

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'DRY-RUN:'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

echo "Target repository: $REPO (dry-run=$DRY_RUN)"

# name|color|description
LABELS='area:security|b60205|Authentication, authorization, tenancy, secrets, uploads
area:platform|1d76db|Django, dependencies, Celery, database
area:data|0e8a16|Schema, migration, findings model
area:imports|5319e7|Parsers and SARIF
area:scanning|fbca04|Orchestration and scanner containers
area:api|0052cc|REST API, OpenAPI, webhooks
area:ux|c5def5|Templates, HTMX, accessibility
area:ops|bfd4f2|CI, Docker, Helm, observability
area:community|d4c5f9|Docs, governance, contributor experience
priority:P0|b60205|Security or release blocker
priority:P1|d93f0b|Required for the current milestone
priority:P2|fbca04|Planned, not urgent
priority:P3|cccccc|Backlog / unsupported
type:bug|d73a4a|Something is broken
type:feature|a2eeef|New capability or improvement
type:docs|0075ca|Documentation only
type:chore|ededed|Maintenance, refactor, tooling
status:blocked|000000|Waiting on an external decision or dependency
status:needs-info|e4e669|Waiting on the reporter
good first issue|7057ff|Scoped, tested, documented contribution
help wanted|008672|Maintainer would welcome a contribution
needs-triage|ffffff|Awaiting a maintainer decision
stale|eeeeee|No activity; will be closed unless updated'

while IFS='|' read -r name color desc; do
  [ -n "$name" ] || continue
  run gh label create "$name" --repo "$REPO" --color "$color" --description "$desc" --force
done <<< "$LABELS"

# title|description  (2.0.7 is intentionally absent: the fixes ship in 2.1.)
MILESTONES='2.1|Clean install < 10 min, zero critical/high dependency vulns, cross-tenant suite green, release + advisory
2.2|SSRF guard, audit-log foundation, Helm skeleton, small bug fixes
3.0-beta|Unified findings model, SARIF-first importer SDK, API v2, 20 importers > 99% fixtures, idempotent reimport
3.0 GA|Multi-tenant operations, SSO/RBAC, orchestration, reporting, HTMX shell
3.1+|HA, integrations, community engine, ASPM groundwork
backlog|Not planned or needs evidence'

if [ "$DRY_RUN" -eq 1 ]; then
  EXISTING=""
else
  EXISTING="$(gh api --paginate "repos/$REPO/milestones?state=all" --jq '.[].title')"
fi

while IFS='|' read -r title desc; do
  [ -n "$title" ] || continue
  if grep -Fxq "$title" <<< "$EXISTING"; then
    echo "milestone exists: $title"
  else
    run gh api -X POST "repos/$REPO/milestones" -f title="$title" -f description="$desc"
  fi
done <<< "$MILESTONES"

if [ "$ENABLE_ISSUES" -eq 1 ]; then
  run gh repo edit "$REPO" --enable-issues
fi
if [ "$ENABLE_PVR" -eq 1 ]; then
  run gh api -X PUT "repos/$REPO/private-vulnerability-reporting"
fi

echo "Done. GitHub Projects boards are not created by this script; see"
echo "docs/roadmap/labels-and-milestones.md for the field layout."
