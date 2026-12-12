# Verify Guardian CLI v1.1.0 on native Linux

Use a native Linux host or VM with Bash, Node.js 18.11 or later, npm, and GNU coreutils. Copy the tarball and `SHA256SUMS.txt` to one directory. Set `GUARDIAN_REPO` to a local copy of the Guardian repository containing the approved QNX fixtures. Run the following from the directory containing the two release assets.

```bash
export GUARDIAN_REPO=/absolute/path/to/threat-modeler

bash <<'GUARDIAN_NATIVE_LINUX'
set -euo pipefail
test "$(uname -s)" = Linux
release_dir="$(pwd -P)"
repo="$(realpath "$GUARDIAN_REPO")"
asset=dynatech-guardian-cli-1.1.0.tgz
sha256sum --check SHA256SUMS.txt

scratch="$(mktemp -d -t guardian-1.1.0.XXXXXXXX)"
mkdir "$scratch/home" "$scratch/prefix" "$scratch/cache"
: > "$scratch/user.npmrc"
: > "$scratch/global.npmrc"
cp -R "$repo/action/qnx-correlation/before" "$scratch/before"
cp -R "$repo/action/qnx-correlation/after" "$scratch/after"
cp "$repo/action/guardian-demo.secpol" "$scratch/guardian-demo.secpol"
printf 'const answer = 42;\n' > "$scratch/clean.js"

cd "$scratch"
env -i PATH="$PATH" HOME="$scratch/home" \
  npm_config_userconfig="$scratch/user.npmrc" \
  npm_config_globalconfig="$scratch/global.npmrc" \
  npm_config_cache="$scratch/cache" \
  npm install --global --prefix "$scratch/prefix" --offline \
    --ignore-scripts --no-audit --no-fund "$release_dir/$asset"

guardian="$scratch/prefix/bin/guardian"
test -L "$guardian"
test -x "$guardian"
test "$("$guardian" --version)" = 'guardian 1.1.0'
"$guardian" scan ./clean.js --no-color
"$guardian" languages --json > languages.json

expect_findings() {
  local status=0
  "$@" || status=$?
  if [ "$status" -ne 2 ]; then
    printf 'Expected exit 2, got %s\n' "$status" >&2
    return 1
  fi
}

expect_findings "$guardian" policy-check ./guardian-demo.secpol --json > policy.json
expect_findings "$guardian" scan ./before --save-baseline baseline.json \
  --json --color=always > before.json
expect_findings "$guardian" verify ./after --baseline baseline.json \
  --json --color=always > verify.json
printf 'scan ./before\nexplain finding 1\nexit\n' | "$guardian" chat > chat.txt
grep -F 'Finding 1:' chat.txt
grep -F 'Goodbye.' chat.txt

node --input-type=module <<'CHECK_JSON'
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
function read(name) {
  const raw = readFileSync(name, 'utf8');
  assert.ok(!raw.includes('\x1b'), name);
  return JSON.parse(raw);
}
assert.ok(read('languages.json').languages.some(entry => entry.label === 'GitHub Actions'));
assert.equal(read('policy.json').findings.length, 4);
const before = read('before.json');
const correlation = before.findings.find(entry => entry.ruleId === 'qnx-policy-io-broader-than-request');
assert.equal(correlation.file, 'src/driver.c');
assert.equal(correlation.qnxEvidence.policyFile, 'policy/driver.secpol');
const check = read('verify.json');
assert.deepEqual([check.fixed, check.remaining, check.added, check.notVerifiable], [1, 1, 0, 0]);
console.log('Machine-readable reports and QNX evidence verified.');
CHECK_JSON

printf '\nIn this terminal, check the colored human result below. Exit 2 is expected.\n'
expect_findings env -u NO_COLOR TERM=xterm-256color "$guardian" scan ./before --color=auto
printf '\nIsolated installation and verification files: %s\n' "$scratch"
GUARDIAN_NATIVE_LINUX
```

The final scan should show cyan headings, amber medium findings, blue low findings and file references, and descriptions in the terminal’s default foreground color. The install directory and npm cache are under the printed scratch path. This procedure uses static fixtures and does not require the QNX SDK.
