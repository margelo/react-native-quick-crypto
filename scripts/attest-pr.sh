#!/usr/bin/env bash

set -euo pipefail
set +x
umask 077

die() {
  echo "$*" >&2
  exit 1
}

usage() {
  echo 'usage: attest-pr.sh [PR_NUMBER | --pr NUMBER]'
}

pr=
case $# in
  0) ;;
  1)
    case $1 in
      -h|--help) usage; exit 0 ;;
      *) pr=$1 ;;
    esac ;;
  2) [[ $1 == --pr ]] || { usage >&2; exit 2; }; pr=$2 ;;
  *) usage >&2; exit 2 ;;
esac

cd "$(git rev-parse --show-toplevel)"
if [[ $# == 0 ]]; then
  pr=$(gh pr view --json number --jq .number)
fi
[[ $pr =~ ^[1-9][0-9]*$ ]] || die 'PR number must be a positive integer'

bin=${AGENTSCM_BIN:-}
if [[ -z $bin ]]; then
  bin=$(command -v agentscm || printf '%s' "$HOME/.agentscm/bin/agentscm")
fi

version_at_least() {
  local version=$1 minimum_minor=$2
  local pattern='^agentscm (0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
  [[ $version =~ $pattern ]] || return 1
  [[ ${BASH_REMATCH[1]} != 0 || ${#BASH_REMATCH[2]} -gt 2 || ${BASH_REMATCH[2]} -ge $minimum_minor ]]
}

version_at_least "$("$bin" --version 2>/dev/null)" 21 || die 'AgentSCM launcher 0.21.0 or newer is required'
version_at_least "$("$bin" local-validation --version 2>/dev/null)" 19 || die 'AgentSCM local-validation companion 0.19.0 or newer is required'
for subcommand in run verify submit status; do
  "$bin" local-validation "$subcommand" --help >/dev/null 2>&1 || die "AgentSCM local-validation $subcommand is required"
done

config_dir=${XDG_CONFIG_HOME:-$HOME/.config}/agentscm
lv_dir=${AGENTSCM_LV_DIR:-$config_dir/local-validation}
key=${AGENTSCM_KEY_FILE:-$lv_dir/boorad.ed25519}
state=${AGENTSCM_STATE_DIR:-$lv_dir/rnqc-attestations}
issuer_id=${AGENTSCM_ISSUER_ID:-boorad}
connections_file=${AGENTSCM_CONNECTIONS_FILE:-$config_dir/connections.json}
repository=${AGENTSCM_REPOSITORY:-margelo/react-native-quick-crypto}
wait_secs=${AGENTSCM_STATUS_WAIT_SECS:-30}
poll_secs=${AGENTSCM_STATUS_POLL_SECS:-3}
[[ $repository =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die 'invalid AGENTSCM_REPOSITORY'
[[ $wait_secs =~ ^(0|[1-9][0-9]{0,8})$ && $poll_secs =~ ^[1-9][0-9]{0,8}$ ]] || die 'invalid Hub status polling interval'
[[ -f $key && -r $key ]] || die 'signing key is missing or unreadable; set AGENTSCM_KEY_FILE'

root=$(pwd -P)
primary_root=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")
resolve_hub() {
  local connection
  if connection=$(jq -ec --arg root "$root" --arg primary "$primary_root" --arg repo "$repository" '
    [.connections[] | select(
      .repo == $repo and .origin_host == "github.com" and
      (.root == $root or .root == $primary) and
      (.hub | type == "string" and length > 0) and
      (.token_file | type == "string" and startswith("/"))
    )] | sort_by(.root != $root) | first
  ' "$connections_file" 2>/dev/null); then
    hub_url=$(jq -r .hub <<<"$connection")
    hub_token=$(jq -r .token_file <<<"$connection")
    [[ -f $hub_token && -r $hub_token ]] && return 0
  fi
  die "connect this checkout with 'agentscm client setup --agent <agent>' and ensure the AgentSCM GitHub App is installed on $repository before submitting"
}

verify_origin_remote() {
  local remote_url normalized
  [[ ${AGENTSCM_ALLOW_LOCAL_REMOTE:-} == 1 ]] && return 0
  remote_url=$(git remote get-url origin 2>/dev/null) || die 'origin remote is not configured'
  normalized=${remote_url%.git}
  case $normalized in
    "https://github.com/$repository"|"git@github.com:$repository"|"ssh://git@github.com/$repository") ;;
    *) die "origin remote ($remote_url) does not match github.com/$repository" ;;
  esac
}

verify_trust_blobs() {
  local rev=$1 listing
  listing=$(git ls-tree "$rev" -- \
    .github/local-validation/recipe.json \
    .github/local-validation/policy.json \
    .github/local-validation/registry.json)
  [[ $(awk '$1 ~ /^100(644|755)$/ && $2 == "blob" { count++ } END { print count + 0 }' <<<"$listing") -eq 3 ]] ||
    die 'trusted local-validation configuration must be three regular Git blobs'
}

head=$(git rev-parse HEAD)
clean_head() {
  local pull worktree_status
  worktree_status=$(git status --porcelain)
  [[ -z $worktree_status && $(git rev-parse HEAD) == "$head" ]] ||
    die 'a clean checkout at the original HEAD is required'
  pull=$(gh api "repos/$repository/pulls/$pr")
  jq -e --arg head "$head" '.state == "open" and .base.ref == "main" and .head.sha == $head' <<<"$pull" >/dev/null ||
    die "PR #$pr must be open, target main, and match local HEAD"
}

verify_origin_remote
clean_head
resolve_hub
initial_hub=$hub_url
git fetch -q origin main
base=$(git rev-parse origin/main)
verify_trust_blobs "$base"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
git archive "$base" .github/local-validation | tar -x -C "$tmp"
trust="$tmp/.github/local-validation"
recipe="$trust/recipe.json"
policy="$trust/policy.json"
registry="$trust/registry.json"
[[ -f $recipe && ! -L $recipe && -f $policy && ! -L $policy && -f $registry && ! -L $registry ]] ||
  die 'trusted local-validation configuration is incomplete'

fresh() {
  clean_head
  git fetch -q origin main
  git diff --quiet "$base" origin/main -- .github/local-validation .github/workflows/local-validation.yml ||
    die 'trusted local-validation inputs changed during validation'
}

queue=()
if [[ ${AGENTSCM_NO_QUEUE:-} != 1 ]]; then
  newest=
  for candidate in "$HOME"/.agentscm/bin/heavy-job-queue-*; do
    if [[ -f $candidate && -x $candidate && ( -z $newest || $candidate -nt $newest ) ]]; then
      newest=$candidate
    fi
  done
  if [[ -n $newest ]]; then
    queue=("$newest" --run "$HOME/.agentscm/heavy-job-queue" "$HOME/.agentscm/attest-pr.lock" attestation)
  else
    echo 'AgentSCM heavy job queue unavailable. Running unqueued.' >&2
  fi
fi

fresh
status=0
${queue[@]+"${queue[@]}"} "$bin" local-validation run --repo . --recipe "$recipe" --policy "$policy" \
  --registry "$registry" --key-file "$key" --issuer-id "$issuer_id" --state-dir "$state" \
  --base-ref main --base-rev "$base" >"$tmp/result.json" || status=$?
envelope=$(jq -er .envelope_sha256 "$tmp/result.json")
outcome=$(jq -er .outcome "$tmp/result.json")
[[ $envelope =~ ^[0-9a-f]{64}$ ]] || die 'producer returned an invalid attestation digest'
case "$status:$outcome" in
  0:pass) verdict_state=success; verdict_outcome=passed ;;
  1:fail) verdict_state=failure; verdict_outcome=failed ;;
  *) die 'producer did not return a signed pass or failure' ;;
esac

fresh
verified=0
"$bin" local-validation verify --repo . --head "$head" --base-ref main --base-rev "$base" \
  --repository "github.com/$repository" --recipe "$recipe" --policy "$policy" --registry "$registry" \
  --envelope "$state/$envelope.envelope.json" --record "$state/$envelope.record.json" \
  >"$tmp/verdict.json" || verified=$?
[[ $verified == "$status" ]] || die 'local verification did not match the signed run'
jq -e --arg head "$head" --arg envelope "$envelope" \
  --arg state "$verdict_state" --arg outcome "$verdict_outcome" '
  .commit == $head and .envelope_sha256 == $envelope and .state == $state and .outcome == $outcome
' "$tmp/verdict.json" >/dev/null || die 'local verification did not match the signed run'
envelope_key_id=$(jq -er '.payload.key_id | select(type == "string" and test("^[0-9a-f]{64}$"))' \
  "$state/$envelope.envelope.json" 2>/dev/null) || die 'signed envelope is missing a valid payload.key_id'
envelope_issuer_id=$(jq -er '.payload.issuer_id | select(type == "string" and length > 0)' \
  "$state/$envelope.envelope.json" 2>/dev/null) || die 'signed envelope is missing a valid payload.issuer_id'

fresh
resolve_hub
[[ $hub_url == "$initial_hub" ]] || die 'Hub connection changed during validation'
"$bin" local-validation submit --state-dir "$state" --attestation "$envelope" \
  --hub-url "$hub_url" --token-file "$hub_token" --proposal "$pr"
[[ $outcome == pass ]] || die "submitted signed failure for PR #$pr (attestation=$envelope)"

deadline=$((SECONDS + wait_secs))
while :; do
  status=0
  "$bin" local-validation status --pr "$pr" --repo . --head "$head" \
    --hub-url "$hub_url" --token-file "$hub_token" --json >"$tmp/status.json" || status=$?
  remaining=$((deadline - SECONDS))
  [[ $status == 3 && $remaining -gt 0 ]] || break
  sleep "$((poll_secs < remaining ? poll_secs : remaining))"
done
[[ $status == 0 ]] || die "Hub has not published signed success for $head (attestation=$envelope) (status=$status)"
jq -e --arg head "$head" --arg key "$envelope_key_id" --arg issuer "$envelope_issuer_id" '
  (.published_head // "" | ascii_downcase) == ($head | ascii_downcase) and
  any(.checks[]?; .context == "agentscm/local-validation" and .state == "success" and
    .key_id == $key and .issuer_id == $issuer)
' "$tmp/status.json" >/dev/null || die "Hub has not published signed success for $head (attestation=$envelope)"

printf 'attestation=%s\nstate_dir=%s\n' "$envelope" "$state"
print_artifacts() {
  local platform=$1 stdout=$2 directory
  [[ -f $stdout ]] || return 0
  directory=$(sed -nE 's|^ARTIFACT_SHA256 sha256=[0-9a-f]{64} path=(.+)/result\.json$|\1|p' "$stdout" | tail -n 1)
  if [[ -n $directory ]]; then
    printf '%s_artifacts=%s\n' "$platform" "$directory"
  fi
}
print_artifacts ios "$state/$envelope.cmd1.stdout"
print_artifacts android "$state/$envelope.cmd2.stdout"
