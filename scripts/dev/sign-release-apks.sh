#!/usr/bin/env bash
# Signs the APKs of one CI build with the KeePassWM key. Used by .github/workflows/modern-ui-sign.yml.
#
# The APKs can come from pull request code, so they are only read here, never run.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() {
    echo "::error::$1" >&2
    exit 1
}

if [[ $# -eq 1 && "$1" == "--self-test" ]]; then
    exec python3 "$SCRIPT_DIR/verify-apk-manifest.py" --self-test
fi

if [[ $# -lt 3 || $# -gt 4 ]]; then
    cat >&2 <<'USAGE'
Usage: scripts/dev/sign-release-apks.sh <input-dir> <output-dir> <build-number> [head-sha]
       scripts/dev/sign-release-apks.sh --self-test

Reads net.apk and nonet.apk from <input-dir> and writes signed copies to <output-dir>.
Needs PERSONAL_KEYSTORE_BASE64, PERSONAL_KEYSTORE_PASS and optionally PERSONAL_KEY_PASS.
USAGE
    exit 2
fi

IN_DIR="$1"
OUT_DIR="$2"
BUILD_NUM="$3"
EXPECTED_HEAD_SHA="${4:-}"
KEY_ALIAS="kp2a"
EXPECTED_CERT="$(<"$SCRIPT_DIR/signing-cert.sha256")"

[[ "$BUILD_NUM" =~ ^[0-9]+$ ]] || die "Invalid build number."
EXPECTED_VERSION_CODE="$((25800 + 10#$BUILD_NUM))"
SHORT_SHA_PATTERN='[0-9a-f]{7}'
if [[ -n "$EXPECTED_HEAD_SHA" ]]; then
    [[ "$EXPECTED_HEAD_SHA" =~ ^[0-9a-f]{40}$ ]] || die "Invalid head commit SHA."
    SHORT_SHA_PATTERN="${EXPECTED_HEAD_SHA:0:7}"
fi
[[ -n "${PERSONAL_KEYSTORE_BASE64:-}" && -n "${PERSONAL_KEYSTORE_PASS:-}" ]] ||
    die "The release environment has no signing key. Run scripts/dev/keystore.sh sync-github."
export PERSONAL_KEYSTORE_PASS
export PERSONAL_KEY_PASS="${PERSONAL_KEY_PASS:-$PERSONAL_KEYSTORE_PASS}"

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/usr/local/lib/android/sdk}}"
BUILD_TOOLS="$(find "$SDK_ROOT/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
[[ -x "$BUILD_TOOLS/apksigner" && -x "$BUILD_TOOLS/aapt2" ]] || die "No Android build tools found in $SDK_ROOT."
command -v python3 >/dev/null 2>&1 || die "python3 is required to verify APK manifests."

verify_manifest_in_apk() {
    local apk="$1" is_nonet="$2"
    local -a manifest_args=()
    if [[ "$is_nonet" == "1" ]]; then
        manifest_args+=(
            --forbid-permission android.permission.INTERNET
            --forbid-permission android.permission.ACCESS_NETWORK_STATE
            --forbid-permission android.permission.REQUEST_INSTALL_PACKAGES
        )
    fi
    # Parse compiled binary AndroidManifest.xml directly (fail-closed) to enforce
    # strict ZIP EOCD/CD/LFH layout, single AndroidManifest.xml entry,
    # android:allowBackup="false", non-debuggable, non-testOnly, no unreviewed
    # dataExtractionRules or non-false fullBackupContent, and NoNet permission bans.
    python3 "$SCRIPT_DIR/verify-apk-manifest.py" ${manifest_args[@]+"${manifest_args[@]}"} -- "$apk" 2>&1
}

# Check everything before the key is written to disk.
VERSION_NAME=""
VERSION_CODE=""
check_apk() {
    local apk="$1" package="$2" is_nonet="$3" badging pattern perms manifest_err
    [[ -f "$apk" && ! -L "$apk" ]] || die "$apk is missing."
    badging="$("$BUILD_TOOLS/aapt2" dump badging "$apk")"
    pattern="^package: name='${package//./\\.}' versionCode='(${EXPECTED_VERSION_CODE})' versionName='([0-9]+\.[0-9]+-wm\.${BUILD_NUM}\+${SHORT_SHA_PATTERN})' "
    [[ "$badging" =~ $pattern ]] || die "$apk does not match expected package $package, versionCode $EXPECTED_VERSION_CODE, build $BUILD_NUM, or commit SHA."
    if [[ -n "$VERSION_NAME" && "$VERSION_CODE $VERSION_NAME" != "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}" ]]; then
        die "The two APKs have different versions."
    fi
    VERSION_CODE="${BASH_REMATCH[1]}"
    VERSION_NAME="${BASH_REMATCH[2]}"
    # A debuggable build would let anyone with ADB access read the app's data.
    if grep -q '^application-debuggable' <<<"$badging"; then
        die "$apk is debuggable."
    fi
    if ! manifest_err="$(verify_manifest_in_apk "$apk" "$is_nonet")"; then
        die "$apk $manifest_err"
    fi
    # Defense-in-depth: also verify aapt2 dump permissions for the Offline (NoNet) APK.
    if [[ "$is_nonet" == "1" ]]; then
        perms="$("$BUILD_TOOLS/aapt2" dump permissions "$apk")"
        for forbidden in \
            android.permission.INTERNET \
            android.permission.ACCESS_NETWORK_STATE \
            android.permission.REQUEST_INSTALL_PACKAGES; do
            if grep -qF "'${forbidden}'" <<<"$perms"; then
                die "$apk (NoNet) must not declare forbidden permission ${forbidden}."
            fi
        done
    fi
}
check_apk "$IN_DIR/net.apk" io.github.wmdanor.keepasswm 0
check_apk "$IN_DIR/nonet.apk" io.github.wmdanor.keepasswm_nonet 1

umask 077
KEY_DIR="$(mktemp -d)"
trap 'rm -rf "$KEY_DIR"' EXIT
base64 -d <<<"$PERSONAL_KEYSTORE_BASE64" >"$KEY_DIR/personal.keystore"

mkdir -p "$OUT_DIR"
for name in net nonet; do
    is_nonet=0
    if [[ "$name" == "nonet" ]]; then
        is_nonet=1
    fi
    # apksigner replaces the signature of the build job, which used a throwaway debug key.
    "$BUILD_TOOLS/apksigner" sign \
        --ks "$KEY_DIR/personal.keystore" \
        --ks-key-alias "$KEY_ALIAS" \
        --ks-pass env:PERSONAL_KEYSTORE_PASS \
        --key-pass env:PERSONAL_KEY_PASS \
        --v4-signing-enabled false \
        --out "$OUT_DIR/$name.apk" \
        "$IN_DIR/$name.apk"
    # Defense-in-depth: re-verify the signed output APK so any archive rewrite by apksigner is checked.
    if ! manifest_err="$(verify_manifest_in_apk "$OUT_DIR/$name.apk" "$is_nonet")"; then
        rm -f "$OUT_DIR/$name.apk"
        die "$OUT_DIR/$name.apk (post-sign) $manifest_err"
    fi
    # Android only installs an update signed with the key of the installed app, so any other key must fail.
    certs="$("$BUILD_TOOLS/apksigner" verify --print-certs "$OUT_DIR/$name.apk" 2>/dev/null |
        sed -n 's/^.*certificate SHA-256 digest: //p')"
    if [[ "$certs" != "$EXPECTED_CERT" ]]; then
        rm -f "$OUT_DIR/$name.apk"
        die "$name.apk is not signed with the KeePassWM key."
    fi
done

echo "Signed $VERSION_NAME (build $VERSION_CODE)."
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
        echo "version_name=$VERSION_NAME"
        echo "version_code=$VERSION_CODE"
        echo "release_ver=${VERSION_NAME%+*}"
    } >>"$GITHUB_OUTPUT"
fi
