#!/usr/bin/env bash
# Signs the APKs of one CI build with the KeePassWM key. Used by .github/workflows/modern-ui-sign.yml.
#
# The APKs can come from pull request code, so they are only read here, never run.
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
    cat >&2 <<'USAGE'
Usage: scripts/dev/sign-release-apks.sh <input-dir> <output-dir> <build-number> [head-sha]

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
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXPECTED_CERT="$(<"$SCRIPT_DIR/signing-cert.sha256")"

die() {
    echo "::error::$1" >&2
    exit 1
}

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

# Check everything before the key is written to disk.
VERSION_NAME=""
VERSION_CODE=""
check_apk() {
    local apk="$1" package="$2" is_nonet="$3" badging pattern perms manifest_xml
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
    # Require android:allowBackup="false" on <application> so Android Auto Backup cannot exfiltrate local secrets/state.
    manifest_xml="$("$BUILD_TOOLS/aapt2" dump xmltree --file AndroidManifest.xml "$apk")"
    if ! awk '
      /^[[:space:]]*E: application / { in_app=1; next }
      in_app && /^[[:space:]]*E: / { in_app=0 }
      in_app && /android:allowBackup\(0x01010280\)=\(type 0x12\)0x0([^0-9a-fA-F]|$)/ { found=1 }
      END { exit(found ? 0 : 1) }
    ' <<<"$manifest_xml"; then
        die "$apk does not explicitly set android:allowBackup=\"false\" on <application>."
    fi
    # Enforce zero-network and no-installer guarantees on the Offline (NoNet) APK.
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
    # apksigner replaces the signature of the build job, which used a throwaway debug key.
    "$BUILD_TOOLS/apksigner" sign \
        --ks "$KEY_DIR/personal.keystore" \
        --ks-key-alias "$KEY_ALIAS" \
        --ks-pass env:PERSONAL_KEYSTORE_PASS \
        --key-pass env:PERSONAL_KEY_PASS \
        --v4-signing-enabled false \
        --out "$OUT_DIR/$name.apk" \
        "$IN_DIR/$name.apk"
    # Android only installs an update signed with the key of the installed app, so any other key must fail.
    certs="$("$BUILD_TOOLS/apksigner" verify --print-certs "$OUT_DIR/$name.apk" 2>/dev/null |
        sed -n 's/^.*certificate SHA-256 digest: //p')"
    [[ "$certs" == "$EXPECTED_CERT" ]] || die "$name.apk is not signed with the KeePassWM key."
done

echo "Signed $VERSION_NAME (build $VERSION_CODE)."
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
        echo "version_name=$VERSION_NAME"
        echo "version_code=$VERSION_CODE"
        echo "release_ver=${VERSION_NAME%+*}"
    } >>"$GITHUB_OUTPUT"
fi
