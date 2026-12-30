#!/usr/bin/env bash

set -euo pipefail
set +x
umask 077

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
real_agentscm="$HOME/.agentscm/bin/agentscm"
[[ -x $real_agentscm ]] || { echo 'installed AgentSCM launcher required for integration test' >&2; exit 1; }

test_root=$(mktemp -d "${TMPDIR:-/tmp}/rnqc-local-validation.XXXXXX")
test_root=$(cd "$test_root" && pwd -P)
trap 'rm -rf -- "$test_root"' EXIT
export HOME="$test_root/home" XDG_CONFIG_HOME="$test_root/config"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
mkdir "$HOME" "$XDG_CONFIG_HOME" "$test_root/bin"
export PATH="$test_root/bin:$PATH"
export AGENTSCM_NO_QUEUE=1 AGENTSCM_STATUS_WAIT_SECS=0 AGENTSCM_STATUS_POLL_SECS=1
export AGENTSCM_ALLOW_LOCAL_REMOTE=1
export AGENTSCM_BIN="$test_root/bin/agentscm" AGENTSCM_ISSUER_ID=fixture
export MOCK_SIGNER_KEY_ID=6c1c81698208e6c2848d7a10ac2ec850468a65c36d1aab53540d8f8c86ca25b8
export AGENTSCM_REPOSITORY=fixture/rnqc AGENTSCM_STATE_DIR="$test_root/state"
export AGENTSCM_KEY_FILE="$test_root/signing-key" AGENTSCM_CONNECTIONS_FILE="$test_root/connections.json"
export GH_TOKEN=synthetic-token IMGBB_API_KEY=synthetic-key
export MOCK_GH_CALLS="$test_root/gh.calls" MOCK_CURL_CALLS="$test_root/curl.calls"
export MOCK_AGENTSCM_CALLS="$test_root/agentscm.calls"
export MOCK_PULL="$test_root/pull.json" MOCK_COMMENTS="$test_root/comments.json"

fail() {
  echo "$*" >&2
  cat "$test_root/output" >&2
  exit 1
}

sha256_file() {
  shasum -a 256 "$1" | awk '{print $1}'
}

cat > "$test_root/bin/gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$MOCK_GH_CALLS"
case "$*" in
  'pr view --json number --jq .number') echo 123 ;;
  'api repos/fixture/rnqc/pulls/123') cat "$MOCK_PULL" ;;
  'api --paginate --slurp repos/fixture/rnqc/issues/123/comments?per_page=100') cat "$MOCK_COMMENTS" ;;
  'api user --jq .login') echo fixture ;;
  'api --method POST repos/fixture/rnqc/issues/123/comments --input '*|\
  'api --method PATCH repos/fixture/rnqc/issues/comments/42 --input '*)
    jq -ce '[{id:42,user:{login:"fixture"},body:.body}] | [.]' "${!#}" > "$MOCK_COMMENTS" ;;
  *) exit 2 ;;
esac
MOCK

cat > "$test_root/bin/curl" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$MOCK_CURL_CALLS"
for arg in "$@"; do
  if [[ $arg == key=\<* ]]; then
    [[ $(<"${arg#key=<}") == "$IMGBB_API_KEY" ]]
  fi
  if [[ $arg == image=@* ]]; then
    [[ -f ${arg#image=@} ]]
  fi
done
printf '{"data":{"url":"https://example.invalid/image.png"}}\n'
MOCK

cat > "$test_root/bin/agentscm" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
if [[ $1 == --version ]]; then
  echo "agentscm ${MOCK_LAUNCHER_VERSION:-0.21.0+fixture}"
  exit
fi
[[ $1 == local-validation ]]
if [[ $2 == --version ]]; then
  echo "agentscm ${MOCK_COMPANION_VERSION:-0.19.0+fixture}"
  exit
fi
if [[ ${3-} == --help ]]; then
  [[ $2 != "${MOCK_MISSING_CAPABILITY:-}" ]]
  exit
fi
command=$2
shift 2
printf '%s\n' "$command" >> "$MOCK_AGENTSCM_CALLS"
option() {
  local name=$1
  shift
  while (( $# > 1 )); do
    if [[ $1 == "$name" ]]; then
      printf '%s\n' "$2"
      return
    fi
    shift
  done
  return 1
}
case $command in
  run|verify)
    [[ $(option --base-ref "$@") == main ]]
    [[ $(option --base-rev "$@") =~ ^[0-9a-f]{40}$ ]]
    for input in recipe policy registry; do
      path=$(option "--$input" "$@")
      cmp "$path" "$MOCK_TRUST/$input.json"
      [[ $path != "$MOCK_CHECKOUT/"* ]]
    done
    if [[ $command == run ]]; then
      if [[ -n ${MOCK_MOVE_BASE:-} ]]; then
        git --git-dir="$MOCK_ORIGIN" update-ref refs/heads/main "$MOCK_MOVE_BASE"
      fi
      jq -cn --arg digest "$MOCK_ENVELOPE" --arg outcome "${MOCK_RUN_OUTCOME:-pass}" \
        '{envelope_sha256:$digest,outcome:$outcome}'
      exit "${MOCK_RUN_EXIT:-0}"
    fi
    jq -cn --arg head "${MOCK_VERIFY_HEAD:-$(option --head "$@")}" \
      --arg digest "$MOCK_ENVELOPE" --arg state "${MOCK_VERIFY_STATE:-success}" \
      --arg outcome "${MOCK_VERIFY_OUTCOME:-passed}" \
      '{commit:$head,envelope_sha256:$digest,state:$state,outcome:$outcome}'
    exit "${MOCK_VERIFY_EXIT:-0}"
    ;;
  submit)
    [[ $(option --hub-url "$@") == https://example.invalid ]]
    [[ $(option --token-file "$@") == "$MOCK_HUB_TOKEN" ]]
    [[ $(option --attestation "$@") == "$MOCK_ENVELOPE" ]]
    [[ $(option --proposal "$@") == 123 ]]
    ;;
  status)
    [[ $(option --pr "$@") == 123 && ${!#} == --json ]]
    [[ $(option --hub-url "$@") == https://example.invalid ]]
    [[ $(option --token-file "$@") == "$MOCK_HUB_TOKEN" ]]
    if [[ -n ${MOCK_DRIFT_HEAD_ON_STATUS:-} ]]; then
      jq -cn --arg head "$MOCK_DRIFT_HEAD_ON_STATUS" \
        '{number:123,state:"open",head:{sha:$head},base:{ref:"main"}}' > "$MOCK_PULL"
    fi
    jq -cn --arg head "${MOCK_PUBLISHED_HEAD:-$(option --head "$@")}" \
      --arg state "${MOCK_CHECK_STATE:-success}" \
      --arg key "${MOCK_KEY_ID:-$MOCK_SIGNER_KEY_ID}" \
      --arg issuer "${MOCK_ISSUER_ID:-fixture}" \
      '{published_head:$head,checks:[{context:"agentscm/local-validation",state:$state,key_id:$key,issuer_id:$issuer}]}'
    exit "${MOCK_STATUS_EXIT:-0}"
    ;;
  *) exit 2 ;;
esac
MOCK
chmod 0755 "$test_root/bin/"{agentscm,curl,gh}

export MOCK_CHECKOUT="$test_root/repo" MOCK_ORIGIN="$test_root/origin.git"
export MOCK_TRUST="$test_root/trusted" MOCK_HUB_TOKEN="$test_root/hub-token"
git init -q --bare "$MOCK_ORIGIN"
git init -qb main "$MOCK_CHECKOUT"
cd "$MOCK_CHECKOUT"
git remote add origin "$MOCK_ORIGIN"
mkdir -p .github/local-validation scripts/local-validation "$MOCK_TRUST"
cp "$SCRIPT_DIR"/../../.github/local-validation/*.json "$MOCK_TRUST/"
cp "$MOCK_TRUST/"*.json .github/local-validation/
git add .github/local-validation
git commit -qm 'Fixture trusted configuration'
git push -q origin main
base=$(git rev-parse HEAD)

printf '\n' >> .github/local-validation/policy.json
git add .github/local-validation/policy.json
git commit -qm 'Fixture changed trust configuration'
changed_base=$(git rev-parse HEAD)
git push -q origin HEAD:refs/heads/changed-trust
git switch -qc feature "$base"
cp "$SCRIPT_DIR/../attest-pr.sh" scripts/
cp "$SCRIPT_DIR/post-screenshots.sh" scripts/local-validation/
for input in policy recipe registry; do
  printf '{}\n' > ".github/local-validation/$input.json"
done
git add scripts .github/local-validation
git commit -qm 'Fixture candidate checkout'
head=$(git rev-parse HEAD)
other_head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

printf 'synthetic hub credential\n' > "$MOCK_HUB_TOKEN"
printf 'synthetic signing key\n' > "$AGENTSCM_KEY_FILE"
jq -cn --arg root "$MOCK_CHECKOUT" --arg token "$MOCK_HUB_TOKEN" \
  '{connections:[{root:$root,hub:"https://example.invalid",token_file:$token,repo:"fixture/rnqc",origin_host:"github.com"}]}' \
  > "$AGENTSCM_CONNECTIONS_FILE"

set_pull() {
  jq -cn --arg head "$1" --arg base "${2:-main}" \
    '{number:123,state:"open",head:{sha:$head},base:{ref:$base}}' > "$MOCK_PULL"
}
set_pull "$head"
echo '[[]]' > "$MOCK_COMMENTS"

ios_dir="$test_root/ios,evidence;dir"
android_dir="$test_root/android,evidence;dir"
mkdir "$ios_dir" "$android_dir" "$AGENTSCM_STATE_DIR"
jq -cn --arg key "$MOCK_SIGNER_KEY_ID" '{payload:{issuer_id:"fixture",key_id:$key}}' > "$test_root/envelope"
export MOCK_ENVELOPE
MOCK_ENVELOPE=$(sha256_file "$test_root/envelope")
evidence="$AGENTSCM_STATE_DIR/$MOCK_ENVELOPE"
cp "$test_root/envelope" "$evidence.envelope.json"

make_artifacts() {
  local platform=$1 dir=$2 stdout=$3
  jq -cn --arg head "$head" --arg platform "$platform" \
    '{schemaVersion:1,status:"passed",platform:$platform,revision:{commit:$head}}' > "$dir/result.json"
  printf '%s screenshot\n' "$platform" > "$dir/$platform-test-result.png"
  printf 'ARTIFACT_SHA256 sha256=%s path=%s\n' \
    "$(sha256_file "$dir/result.json")" "$dir/result.json" \
    "$(sha256_file "$dir/$platform-test-result.png")" "$dir/$platform-test-result.png" > "$stdout"
}

make_record() {
  jq -cn --arg head "$head" --arg ios "$(sha256_file "$evidence.cmd1.stdout")" \
    --arg android "$(sha256_file "$evidence.cmd2.stdout")" \
    '{subject:{commit:$head},results:[{stdout_sha256:$ios},{stdout_sha256:$android}]}' > "$evidence.record.json"
}

make_artifacts ios "$ios_dir" "$evidence.cmd1.stdout"
make_artifacts android "$android_dir" "$evidence.cmd2.stdout"
make_record

screenshot=(scripts/local-validation/post-screenshots.sh --post --pr 123 --repository fixture/rnqc
  --attestation "$MOCK_ENVELOPE" --state-dir "$AGENTSCM_STATE_DIR"
  --ios-artifacts "$ios_dir" --android-artifacts "$android_dir"
  --hub-url https://example.invalid --hub-token-file "$MOCK_HUB_TOKEN")

clear_calls() {
  : > "$MOCK_CURL_CALLS"
  : > "$MOCK_GH_CALLS"
  : > "$MOCK_AGENTSCM_CALLS"
}

expect_failure() {
  local message=$1
  shift
  clear_calls
  if "$@" > "$test_root/output" 2>&1; then
    fail "unexpected success ($message)"
  fi
  grep -Fq "$message" "$test_root/output" || fail "missing expected error ($message)"
  [[ ! -s $MOCK_CURL_CALLS ]] || fail "unexpected image upload ($message)"
  if grep -Eq 'api --method (POST|PATCH)' "$MOCK_GH_CALLS"; then
    fail "unexpected comment mutation ($message)"
  fi
}

clear_calls
"${screenshot[@]}" > "$test_root/output" 2>&1 || fail 'screenshot POST failed'
grep -Fq 'api --method POST repos/fixture/rnqc/issues/123/comments' "$MOCK_GH_CALLS"
[[ $(wc -l < "$MOCK_CURL_CALLS") -eq 2 ]]
if grep -Fq "$IMGBB_API_KEY" "$MOCK_CURL_CALLS"; then
  fail 'IMGBB_API_KEY leaked into curl process arguments'
fi
jq -e --arg marker "<!-- rnqc-local-e2e-evidence:v1 head=$head attestation=$MOCK_ENVELOPE -->" \
  '.[0][0].body | startswith($marker)' "$MOCK_COMMENTS" >/dev/null
clear_calls
"${screenshot[@]}" > "$test_root/output" 2>&1 || fail 'screenshot PATCH failed'
grep -Fq 'api --method PATCH repos/fixture/rnqc/issues/comments/42' "$MOCK_GH_CALLS"

printf 'signed stdout without artifact hashes\n' > "$evidence.cmd1.stdout"
make_record
expect_failure 'ios result hash is absent' "${screenshot[@]}"
make_artifacts ios "$ios_dir" "$evidence.cmd1.stdout"
make_record
printf 'tampering\n' >> "$android_dir/android-test-result.png"
expect_failure 'android screenshot hash is absent' "${screenshot[@]}"
make_artifacts android "$android_dir" "$evidence.cmd2.stdout"
set_pull "$other_head"
expect_failure 'PR head differs' "${screenshot[@]}"
set_pull "$head" next
expect_failure 'targets next' "${screenshot[@]}"
set_pull "$head"
expect_failure 'does not match github.com/fixture/rnqc' env AGENTSCM_ALLOW_LOCAL_REMOTE=0 "${screenshot[@]}"
expect_failure 'attestation does not verify' env MOCK_VERIFY_EXIT=1 "${screenshot[@]}"
expect_failure 'attestation does not verify' env MOCK_VERIFY_HEAD="$other_head" "${screenshot[@]}"
expect_failure 'status=3' env MOCK_STATUS_EXIT=3 "${screenshot[@]}"
expect_failure 'status=1' env MOCK_STATUS_EXIT=1 "${screenshot[@]}"
expect_failure 'Hub has not published signed success' env MOCK_CHECK_STATE=exempt "${screenshot[@]}"
expect_failure 'Hub has not published signed success' env MOCK_PUBLISHED_HEAD="$other_head" "${screenshot[@]}"
expect_failure 'Hub has not published signed success' env MOCK_KEY_ID=0000000000000000000000000000000000000000000000000000000000000000 "${screenshot[@]}"
expect_failure 'Hub has not published signed success' env MOCK_ISSUER_ID=other "${screenshot[@]}"
expect_failure 'changed during screenshot publication' env MOCK_DRIFT_HEAD_ON_STATUS="$other_head" "${screenshot[@]}"
set_pull "$head"

printf '{"key_id":"%s"}\n' "$MOCK_SIGNER_KEY_ID" > "$test_root/bad-envelope"
bad_digest=$(sha256_file "$test_root/bad-envelope")
cp "$test_root/bad-envelope" "$AGENTSCM_STATE_DIR/$bad_digest.envelope.json"
cp "$evidence.record.json" "$AGENTSCM_STATE_DIR/$bad_digest.record.json"
expect_failure 'missing a valid payload.key_id' \
  scripts/local-validation/post-screenshots.sh --post --pr 123 --repository fixture/rnqc \
  --attestation "$bad_digest" --state-dir "$AGENTSCM_STATE_DIR" \
  --ios-artifacts "$ios_dir" --android-artifacts "$android_dir" \
  --hub-url https://example.invalid --hub-token-file "$MOCK_HUB_TOKEN"

expect_failure 'launcher 0.21.0' env MOCK_LAUNCHER_VERSION=0.5.0 "${screenshot[@]}"
expect_failure 'launcher 0.21.0' env MOCK_LAUNCHER_VERSION=0.21.0-alpha.1 "${screenshot[@]}"
expect_failure 'companion 0.19.0' env MOCK_COMPANION_VERSION=0.18.0 "${screenshot[@]}"
expect_failure 'local-validation status is required' env MOCK_MISSING_CAPABILITY=status "${screenshot[@]}"
echo 'Screenshot posting regressions passed'

attest=scripts/attest-pr.sh
clear_calls
"$attest" > "$test_root/output" 2>&1 || fail 'attestation producer failed'
[[ $(cat "$MOCK_AGENTSCM_CALLS") == $'run\nverify\nsubmit\nstatus' ]]
for summary in "attestation=$MOCK_ENVELOPE" "state_dir=$AGENTSCM_STATE_DIR" \
  "ios_artifacts=$ios_dir" "android_artifacts=$android_dir"; do
  grep -Fxq "$summary" "$test_root/output"
done

touch dirty
expect_failure 'a clean checkout' "$attest" --pr 123
[[ ! -s $MOCK_AGENTSCM_CALLS ]]
rm dirty
set_pull "$other_head"
expect_failure 'match local HEAD' "$attest" 123
set_pull "$head" next
expect_failure 'target main' "$attest" 123
set_pull "$head"
expect_failure 'signing key is missing' env AGENTSCM_KEY_FILE="$test_root/missing" "$attest" 123
expect_failure 'connect this checkout' env AGENTSCM_CONNECTIONS_FILE="$test_root/missing" "$attest" 123
expect_failure 'does not match github.com/fixture/rnqc' env AGENTSCM_ALLOW_LOCAL_REMOTE=0 "$attest" 123
expect_failure 'Hub has not published signed success' env MOCK_KEY_ID=0000000000000000000000000000000000000000000000000000000000000000 "$attest" 123
expect_failure 'Hub has not published signed success' env MOCK_ISSUER_ID=other "$attest" 123
expect_failure 'trusted local-validation inputs changed' env MOCK_MOVE_BASE="$changed_base" "$attest" 123
[[ $(cat "$MOCK_AGENTSCM_CALLS") == run ]]
git --git-dir="$MOCK_ORIGIN" update-ref refs/heads/main "$base"
expect_failure 'local verification did not match' env MOCK_VERIFY_HEAD="$other_head" "$attest" 123
[[ $(cat "$MOCK_AGENTSCM_CALLS") == $'run\nverify' ]]
expect_failure 'submitted signed failure' env MOCK_RUN_EXIT=1 MOCK_RUN_OUTCOME=fail \
  MOCK_VERIFY_EXIT=1 MOCK_VERIFY_OUTCOME=failed MOCK_VERIFY_STATE=failure "$attest" 123
[[ $(cat "$MOCK_AGENTSCM_CALLS") == $'run\nverify\nsubmit' ]]
expect_failure 'status=3' env MOCK_STATUS_EXIT=3 "$attest" 123
expect_failure 'status=1' env MOCK_STATUS_EXIT=1 "$attest" 123
echo 'Attestation producer regressions passed'

# Verify against the installed companion using a temporary key and a fast recipe.
real_repo="$test_root/real"
git init -qb main "$real_repo"
git init -q --bare "$test_root/real-origin.git"
cd "$real_repo"
git remote add origin "$test_root/real-origin.git"
trust=.github/local-validation
mkdir -p "$trust"
echo '{}' > package.json
# AgentSCM hashes the compact serialized recipe in struct field order.
recipe='{"recipe_id":"fixture","commands":[{"id":"node","argv":["node","--version"],"timeout_secs":15}],"dependency_files":["package.json"],"toolchain_probes":[["node","--version"]]}'
printf '%s\n' "$recipe" > "$trust/recipe.json"
recipe_sha=$(printf '%s' "$recipe" | shasum -a 256 | awk '{print $1}')
repository=github.com/fixture/rnqc
jq -cn --arg repository "$repository" --arg digest "$recipe_sha" \
  '{repository:$repository,recipe_sha256:$digest,required_services:{postgres:false,s3:false},max_age_seconds:3600,epoch:1,exempt_paths:["*.md"]}' \
  > "$trust/policy.json"
real_key="$test_root/disposable.ed25519"
real_state="$test_root/real-state"
public_key=$("$real_agentscm" local-validation key-generate "$real_key")
now=$(date +%s)
jq -cn --arg repository "$repository" --argjson key "$public_key" \
  --argjson start "$(((now - 60) * 1000))" --argjson end "$(((now + 7200) * 1000))" '
  {version:1,repository:$repository,epoch:1,issuers:[{
    issuer_id:"fixture",trust_domain:"fixture",common_control:{state:"unknown"},allowed_check_kinds:["command/v1"],
    keys:[{key_id:$key.verification_key_id,public_key_hex:$key.public_key_hex,not_before_ms:$start,not_after_ms:$end}]
  }]}
' > "$trust/registry.json"
git add "$trust" package.json
git commit -qm 'Fixture trust inputs without verifier workflow'
git push -q origin main
git switch -qc feature
echo 'fixture' > source.txt
git add source.txt
git commit -qm 'Exercise real local-validation'
real_head=$(git rev-parse HEAD)
real_trust="$test_root/real-trust"
mkdir "$real_trust"
git archive origin/main "$trust" | tar -x -C "$real_trust"
inputs=(--recipe "$real_trust/$trust/recipe.json" --policy "$real_trust/$trust/policy.json"
  --registry "$real_trust/$trust/registry.json" --repo . --base-ref main --base-rev origin/main)
"$real_agentscm" local-validation run "${inputs[@]}" --issuer-id fixture --key-file "$real_key" \
  --state-dir "$real_state" > "$test_root/output" || fail 'real producer failed'
real_envelope=$(jq -er 'select(.outcome == "pass").envelope_sha256' "$test_root/output")
"$real_agentscm" local-validation verify "${inputs[@]}" --head "$real_head" --repository "$repository" \
  --envelope "$real_state/$real_envelope.envelope.json" --record "$real_state/$real_envelope.record.json" \
  > "$test_root/output" || fail 'real verification failed'
jq -e --arg head "$real_head" --arg digest "$real_envelope" '
  .state == "success" and .outcome == "passed" and .commit == $head and .envelope_sha256 == $digest
' "$test_root/output" >/dev/null || fail 'real verdict did not match'
jq -e '.payload.issuer_id == "fixture" and (.payload.key_id | test("^[0-9a-f]{64}$"))' \
  "$real_state/$real_envelope.envelope.json" >/dev/null || fail 'real envelope payload signer shape did not match'
echo 'Real AgentSCM signing and verification passed without a verifier workflow'
