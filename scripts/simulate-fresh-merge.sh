#!/usr/bin/env bash
# simulate-fresh-merge.sh
#
# Simulates a fresh merge of the current PR branch with the latest base branch.
# This ensures CI checks run against the actual merge result, not a stale merge preview.
#
# Usage:
#   BASE_REF=main bash scripts/simulate-fresh-merge.sh
#
# Environment variables:
#   BASE_REF  The base branch to merge with (e.g. "main"). Required.
#
# Exit code 0 = merge succeeded or not needed; non-zero = merge conflict detected.
#
# See docs/case-studies/issue-23 for why this is critical.

set -euo pipefail

# Checkout removes its credentials before this step. Authenticate only the
# separate base fetch, without adding the read token to Git config or argv.
fetch_header=
if [ -n "${FRESH_MERGE_TOKEN:-}" ]; then
  export -n FRESH_MERGE_TOKEN
  encoded=$(printf 'x-access-token:%s' "$FRESH_MERGE_TOKEN" | base64 | tr -d '\r\n')
  fetch_header="Authorization: Basic $encoded"
  unset FRESH_MERGE_TOKEN encoded
fi

fetch_base() {
  if [ -n "$fetch_header" ]; then
    FRESH_MERGE_HEADER="$fetch_header" git \
      --config-env="http.$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.extraheader=FRESH_MERGE_HEADER" \
      fetch origin "$@"
  else
    git fetch origin "$@"
  fi
}

echo "=== Synchronizing PR with latest $BASE_REF ==="
echo "This prevents stale merge preview issues (see docs/case-studies/issue-23)"
echo ""

# Configure git for merge
# The 41898282+ prefix is what links the commit to the github-actions[bot]
# account. Without it the commit is "unattributed", and a ruleset with
# require_extra_approval_for_unattributed_changes will demand a human
# approval before an automated release pull request can be merged.
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git config user.name "github-actions[bot]"

# Fetch the latest base branch
echo "Fetching latest $BASE_REF..."

# A transient failure of this one fetch used to end the job under
# set -e (a runner-side DNS blip turned a required check red). Retry with
# backoff; a base branch that truly cannot be fetched must still fail,
# because silently skipping the merge simulation is the false negative this
# check exists to prevent.
fetch_with_retry() {
  local attempt=1
  local max_attempts=5
  local delay="${FRESH_MERGE_RETRY_DELAY_SECONDS:-5}"

  while :; do
    if fetch_base "$@"; then
      return 0
    fi
    if [ "$attempt" -ge "$max_attempts" ]; then
      echo "::error::git fetch origin $* failed $max_attempts times; the base branch could not be read" >&2
      return 1
    fi
    echo "git fetch origin $* failed (attempt $attempt/$max_attempts); retrying in $((delay * attempt))s" >&2
    sleep "$((delay * attempt))"
    attempt=$((attempt + 1))
  done
}

fetch_with_retry "$BASE_REF"
unset fetch_header

# Get current and base branch info
CURRENT_SHA=$(git rev-parse HEAD)
BASE_SHA=$(git rev-parse "origin/$BASE_REF")

echo "Current checkout (merge preview): $CURRENT_SHA"
echo "Latest base branch ($BASE_REF): $BASE_SHA"
echo ""

# Check if base branch has new commits not in the merge preview
BEHIND_COUNT=$(git rev-list --count "HEAD..origin/$BASE_REF")

if [ "$BEHIND_COUNT" -eq 0 ]; then
  echo "Merge preview is up-to-date with $BASE_REF. No simulation needed."
else
  echo "Base branch has $BEHIND_COUNT new commit(s) since PR was opened/synced."
  echo "Simulating fresh merge to validate actual merge result..."
  echo ""

  # Attempt to merge the latest base branch
  if git merge "origin/$BASE_REF" --no-edit; then
    echo ""
    echo "Fresh merge simulation successful!"
    echo "Checks will now run against the up-to-date merged state."
  else
    echo ""
    echo "::error::Merge conflict detected! PR needs to be rebased/updated before it can be merged."
    echo "The PR branch is out of sync with $BASE_REF and cannot be automatically merged."
    exit 1
  fi
fi
echo ""
