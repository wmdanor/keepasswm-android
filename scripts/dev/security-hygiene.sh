#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

UPSTREAM_BASE="5fe3c7d"
base_ref=""

while [[ $# -gt 0 ]]; do
    case "$1" in
    --base)
        base_ref="$2"
        shift 2
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/security-hygiene.sh [--base <git-ref>]

Runs deterministic static security and fork-invariant hygiene checks over the
changed C#/Android files relative to <git-ref> (defaults to origin/modern-ui if
available, else HEAD~1).
EOF
        exit 0
        ;;
    *)
        echo "Unknown argument: $1" >&2
        exit 2
        ;;
    esac
done

if [[ -z "$base_ref" ]]; then
    if git rev-parse --verify --quiet origin/modern-ui >/dev/null; then
        base_ref="origin/modern-ui"
    elif git rev-parse --verify --quiet HEAD~1 >/dev/null; then
        base_ref="HEAD~1"
    else
        base_ref="$UPSTREAM_BASE"
    fi
fi

failures=0
fail() {
    echo "FAIL [security-hygiene]: $1" >&2
    failures=$((failures + 1))
}

# 1. Ensure no private signing keystores are tracked in git
tracked_keystores="$(git ls-files '*.keystore' '*.jks' '*.pfx' '*.p12' || true)"
if [[ -n "$tracked_keystores" ]]; then
    fail "Signing keystore/certificate file(s) tracked in git: $tracked_keystores"
fi

# 1b. Ensure no compiled keepasswm_core native libraries are tracked in git
tracked_core_libs="$(git ls-files '*libkeepasswm_core*' || true)"
if [[ -n "$tracked_core_libs" ]]; then
    fail "Compiled keepasswm_core binary tracked in git (must be built from source): $tracked_core_libs"
fi

# 2. Ensure Classic manifests never receive Modern version placeholders
for classic_manifest in \
    "src/keepass2android-app/Manifests/AndroidManifest_net.xml" \
    "src/keepass2android-app/Manifests/AndroidManifest_nonet.xml"; do
    if [[ -f "$classic_manifest" ]] && grep -q 'modernVersion' "$classic_manifest"; then
        fail "Classic manifest $classic_manifest must not contain modernVersion placeholders."
    fi
done

# 2b. Ensure Offline & Classic manifests never request REQUEST_INSTALL_PACKAGES
for no_install_manifest in \
    "src/keepass2android-app/Manifests/AndroidManifest_modern_nonet.xml" \
    "src/keepass2android-app/Manifests/AndroidManifest_net.xml" \
    "src/keepass2android-app/Manifests/AndroidManifest_nonet.xml"; do
    if [[ -f "$no_install_manifest" ]] && grep -q 'REQUEST_INSTALL_PACKAGES' "$no_install_manifest"; then
        fail "Manifest $no_install_manifest must not declare REQUEST_INSTALL_PACKAGES."
    fi
done

# 2c. Lock screen and IPC invariants which unit tests cannot cover
app_dir="src/keepass2android-app"
if grep -q 'AppSettingsActivity' "$app_dir/QuickUnlock.cs"; then
    fail "QuickUnlock.cs must not open the settings: the user is not authenticated yet."
fi
if ! grep -q 'SettingsAccessPolicy.IsScreenAllowed' "$app_dir/settings/AppSettingsActivity.cs"; then
    fail "AppSettingsActivity.cs must check SettingsAccessPolicy before showing a screen."
fi
if ! grep -q 'ContentProvider(.*Exported = false' "$app_dir/AttachmentContentProvider.cs"; then
    fail "AttachmentContentProvider must not be exported: decrypted attachments are shared by URI grant only."
fi

if ! grep -A2 'intent.Action == Intents.CopyStringToClipboard$' "$app_dir/services/CopyToClipboardService.cs" | grep -q 'NotSticky'; then
    fail "CopyToClipboardService must not have copied secrets redelivered after the app was closed."
fi

# 2d. ALL workflows must only use actions pinned to a 40-char commit SHA and obey PR least-privilege invariants
python3 - <<'PY' || fail "Workflow static security checks failed."
import glob
import re
import sys

errors = []
paths = sorted(set(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml")))
if not paths:
    print("ERROR: no GitHub workflow files found", file=sys.stderr)
    sys.exit(1)

pinned_count = 0
for path in paths:
    raw_lines = open(path, encoding="utf-8").read().splitlines()
    clean_lines = [re.sub(r"(?<!\S)#.*$", "", ln) for ln in raw_lines]
    clean_text = "\n".join(clean_lines)

    for lineno, line in enumerate(raw_lines, 1):
        m = re.match(r"^\s*-?\s*uses:\s*([^\s#]+)", line)
        if m:
            ref = m.group(1)
            if not ref.startswith(("./", "docker://")):
                if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref):
                    errors.append(f"{path}:{lineno}: action not pinned to 40-char SHA: {ref}")
                else:
                    pinned_count += 1

    has_pr = bool(
        re.search(r"(?m)^\s+(?:-\s*)?pull_request\s*(?::|$)", clean_text)
        or re.search(r"(?m)^on:\s*(?:pull_request\b|\[[^\]]*\bpull_request\b)", clean_text)
    )
    if has_pr:
        if not re.search(r"(?m)^\s*permissions\s*:", clean_text):
            errors.append(f"{path}: pull_request workflow must declare explicit permissions")
        if re.search(r"(?m)^\s*permissions\s*:\s*write-all\b", clean_text) or re.search(
            r"(?m)^\s*[a-z-]+\s*:\s*write\b", clean_text
        ):
            errors.append(f"{path}: pull_request workflow must not request write permissions")

    has_prt = bool(
        re.search(r"(?m)^\s+(?:-\s*)?pull_request_target\s*(?::|$)", clean_text)
        or re.search(r"(?m)^on:\s*(?:pull_request_target\b|\[[^\]]*\bpull_request_target\b)", clean_text)
    )
    if has_prt:
        for idx, ln in enumerate(clean_lines):
            m = re.match(r"^(\s*)(?:-\s*)?uses:\s*actions/checkout@", ln)
            if not m:
                continue
            step_indent = len(m.group(1))
            block = [ln]
            for next_ln in clean_lines[idx + 1 :]:
                if next_ln.strip() and len(next_ln) - len(next_ln.lstrip()) <= step_indent and re.match(r"^\s*-\s+", next_ln):
                    break
                if next_ln.strip() and len(next_ln) - len(next_ln.lstrip()) < step_indent:
                    break
                block.append(next_ln)
            block_text = "\n".join(block)
            if not re.search(r"(?m)^\s*persist-credentials\s*:\s*false(?:\s|$)", block_text):
                errors.append(f"{path}:{idx + 1}: pull_request_target checkout step must set persist-credentials: false")
            if not re.search(r"(?m)^\s*ref\s*:\s*modern-ui(?:\s|$)", block_text):
                errors.append(f"{path}:{idx + 1}: pull_request_target checkout step must explicitly pin ref: modern-ui")

if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    sys.exit(1)
print(f"OK [workflows]: {len(paths)} workflows verified ({pinned_count} SHA-pinned actions, least-privilege PR gates).")
PY

# 2e. Only the signing workflow, which never runs pull request code, may use the signing key
signing_workflow=".github/workflows/modern-ui-sign.yml"
if [[ "$(grep -rl 'PERSONAL_KEY' .github/workflows)" != "$signing_workflow" ]]; then
    fail "Only $signing_workflow may use the PERSONAL_KEY* signing secrets."
fi
if grep -qE '^[[:space:]]*(pull_request|pull_request_target):' "$signing_workflow"; then
    fail "$signing_workflow must not run on pull request events."
fi
if ! ./scripts/dev/sign-release-apks.sh --self-test; then
    fail "scripts/dev/sign-release-apks.sh --self-test failed."
fi

# 3. Collect added lines across committed branch delta + working tree and check Android/KP2A security invariants
python3 - "$base_ref" <<'PY' || fail "Diff static hygiene checks failed."
import re
import subprocess
import sys

base_ref = sys.argv[1]
has_base = subprocess.run(["git", "rev-parse", "--verify", "--quiet", base_ref], capture_output=True).returncode == 0
diff_cmd = ["git", "diff", "--unified=0", base_ref] if has_base else ["git", "diff", "--unified=0", "HEAD"]
proc = subprocess.run(diff_cmd, capture_output=True, text=True, check=False)
diff_text = proc.stdout

current_file = None
violations = []

for raw_line in diff_text.splitlines():
    if raw_line.startswith("+++ b/"):
        current_file = raw_line[6:]
        continue
    if not current_file or not raw_line.startswith("+") or raw_line.startswith("+++"):
        continue

    added = raw_line[1:]
    if "security-audit-ok:" in added:
        continue

    is_modern_cs = (
        (current_file.startswith("src/keepass2android-app/modern/") or current_file.startswith("src/Kp2aModern.Core/"))
        and current_file.endswith(".cs")
    )

    if is_modern_cs:
        # Enforce plain-text rendering of untrusted KDBX fields in Modern UI
        if re.search(r"\b(WebView|LoadDataWithBaseURL|Html\.FromHtml|JavaScriptEnabled\s*=\s*true)\b", added):
            violations.append(f"{current_file}: unsafe HTML/WebView sink added in Modern UI: {added.strip()}")

        # Disallow shell / process execution sinks in Modern UI & Core
        if re.search(r"\b(Process\.Start|Runtime\.GetRuntime\(\)\.Exec)\b", added):
            violations.append(f"{current_file}: process execution sink added: {added.strip()}")

        # Disallow logging sensitive secret variables
        if re.search(r"\b(Kp2aLog\.Log|Log\.(Debug|Info|Warn|Error|Verbose))\b", added) and re.search(
            r"\b(password|masterKey|totpSecret|privateKey|rawPwd)\b", added, re.IGNORECASE
        ):
            violations.append(f"{current_file}: potential secret logging in Android/Kp2a log call: {added.strip()}")

        # Require CopyToClipboardService (timed clear) instead of raw ClipboardManager.PrimaryClip writes
        if re.search(r"\bPrimaryClip\s*=|\bSetPrimaryClip\s*\(", added):
            violations.append(
                f"{current_file}: raw ClipboardManager write bypasses CopyToClipboardService timeout: {added.strip()}"
            )

        # Prevent accidentally exporting Modern activities without explicit review
        if re.search(r"\bExported\s*=\s*true\b", added):
            violations.append(f"{current_file}: Exported = true added on Modern activity/component: {added.strip()}")

if violations:
    for v in violations:
        print(f"ERROR: {v}", file=sys.stderr)
    sys.exit(1)
print(f"OK [diff hygiene]: scanned delta against {base_ref} with 0 violations.")
PY

# 4. Validate any repo skill frontmatter if .agents/skills exists
if [[ -d ".agents/skills" ]]; then
    python3 - <<'PY' || fail "Skill frontmatter validation failed."
import glob
import sys

skills = sorted(glob.glob(".agents/skills/*/SKILL.md"))
for path in skills:
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    if len(lines) < 4 or lines[0].strip() != "---":
        print(f"ERROR: {path} missing opening YAML frontmatter '---'", file=sys.stderr)
        sys.exit(1)
    try:
        end_idx = lines[1:].index("---") + 1
    except ValueError:
        print(f"ERROR: {path} missing closing YAML frontmatter '---'", file=sys.stderr)
        sys.exit(1)
    fm = "\n".join(lines[1:end_idx])
    if "name:" not in fm or "description:" not in fm:
        print(f"ERROR: {path} frontmatter must define name and description", file=sys.stderr)
        sys.exit(1)
print(f"OK [skills]: validated frontmatter in {len(skills)} repo skills.")
PY
fi

if [[ "$failures" -ne 0 ]]; then
    exit 1
fi
echo "PASS: static security hygiene checks passed."
