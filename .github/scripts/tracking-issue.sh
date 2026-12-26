#!/usr/bin/env bash
# Files the tracking issue of a failed scheduled run, or comments on the open one with the same title.
#
# Usage: tracking-issue.sh <title> <body> <label>...
# `testing-infra` is added to the labels of every tracking issue and need not be passed.
# Environment: GH_TOKEN (`issues: write`) and GITHUB_REPOSITORY.
set -euo pipefail

if (($# < 3)); then
  echo "usage: ${0##*/} <title> <body> <label>..." >&2
  exit 2
fi

# Exported: `gh --jq` takes no `--arg`, so the filter reads it through `env`.
export title="$1"
body="$2"
shift 2

tracking_label=testing-infra

# The search is fuzzy, so only an exact title match counts as the existing issue. The label, which
# only collaborators can set, keeps an outsider's issue with that title from absorbing the reports.
existing=$(gh issue list --repo "$GITHUB_REPOSITORY" --label "$tracking_label" --search "in:title \"${title}\"" --state open --json number,title --jq 'map(select(.title == env.title)) | .[0].number // empty')
if [[ -n "$existing" ]]; then
  gh issue comment "$existing" --repo "$GITHUB_REPOSITORY" --body "$body"
else
  labels=(--label "$tracking_label")
  for label in "$@"; do
    labels+=(--label "$label")
  done
  gh issue create --repo "$GITHUB_REPOSITORY" --title "$title" --body "$body" "${labels[@]}"
fi
