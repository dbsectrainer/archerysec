#!/usr/bin/env bash
# List the licenses of installed third-party Python packages, flagging
# strong-copyleft and unknown ones. Uses only the standard library.
#   scripts/license-audit.sh
set -euo pipefail
uv run python - <<'PY'
import collections
from importlib import metadata

def license_of(dist):
    md = dist.metadata
    expr = md.get("License-Expression")
    if expr:
        return expr
    classifiers = [c.split("::")[-1].strip() for c in md.get_all("Classifier") or []
                   if c.startswith("License ::")]
    if classifiers:
        return "; ".join(classifiers)
    text = (md.get("License") or "").strip().splitlines()
    return text[0][:60] if text and text[0] else "UNKNOWN"

groups = collections.defaultdict(list)
for dist in metadata.distributions():
    groups[license_of(dist)].append(dist.metadata["Name"])

review = []
for lic, names in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    flag = ""
    low = lic.lower()
    if "unknown" in low:
        flag = "  <-- review"
    elif "gpl" in low and "lgpl" not in low:
        flag = "  <-- copyleft: check compatibility"
    if flag:
        review.append((lic, names))
    print(f"{len(names):4d}  {lic}{flag}")

print("\nPackages needing review:")
for lic, names in review:
    print(f"  {lic}: {', '.join(sorted(names))}")
if not review:
    print("  (none)")
PY
