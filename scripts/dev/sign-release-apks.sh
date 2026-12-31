#!/usr/bin/env bash
# Signs the APKs of one CI build with the KeePassWM key. Used by .github/workflows/modern-ui-sign.yml.
#
# The APKs can come from pull request code, so they are only read here, never run.
set -euo pipefail

die() {
    echo "::error::$1" >&2
    exit 1
}

# Validates `aapt2 dump xmltree --file AndroidManifest.xml` output on stdin.
# Enforces fail-closed invariants on the single top-level <application> under <manifest>:
#   - android:allowBackup(0x01010280) MUST be explicitly present once and false
#     (accepts modern aapt2 `=false` and legacy typed hex `=(type 0x12)0x0`).
#   - android:debuggable(0x0101000f), if present, MUST be false.
#   - android:testOnly(0x01010272), if present, MUST be false.
check_manifest_xmltree() {
    local err
    if ! err="$(awk '
      function ltrim_len(s) {
        match(s, /^[[:space:]]*/)
        return RLENGTH
      }
      /^[[:space:]]*E:[[:space:]]+/ {
        indent = ltrim_len($0)
        tag = $0
        sub(/^[[:space:]]*E:[[:space:]]+/, "", tag)
        sub(/[[:space:](\r].*$/, "", tag)
        while (top > 0 && stack_indent[top] >= indent) {
          top--
        }
        top++
        stack_indent[top] = indent
        stack_tag[top] = tag
        if (top == 1) {
          if (tag == "manifest") {
            manifest_count++
          } else {
            other_root++
          }
        }
        if (top == 2 && stack_tag[1] == "manifest" && stack_tag[2] == "application") {
          in_app = 1
          app_indent = indent
          app_count++
        } else {
          in_app = 0
        }
        next
      }
      in_app && /^[[:space:]]*A:[[:space:]]+/ {
        if (ltrim_len($0) <= app_indent) {
          in_app = 0
          next
        }
        if ($0 ~ /^[[:space:]]*A:[[:space:]]+[^=]*\(0x01010280\)=/) {
          if ($0 ~ /^[[:space:]]*A:[[:space:]]+(http:\/\/schemas\.android\.com\/apk\/res\/)?android:allowBackup\(0x01010280\)=(false|\(type 0x12\)0x0+)[[:space:]]*$/) {
            allow_backup_false++
          } else {
            allow_backup_bad++
          }
        }
        if ($0 ~ /^[[:space:]]*A:[[:space:]]+[^=]*\(0x0101000f\)=/) {
          if ($0 !~ /^[[:space:]]*A:[[:space:]]+(http:\/\/schemas\.android\.com\/apk\/res\/)?android:debuggable\(0x0101000f\)=(false|\(type 0x12\)0x0+)[[:space:]]*$/) {
            debuggable_bad++
          }
        }
        if ($0 ~ /^[[:space:]]*A:[[:space:]]+[^=]*\(0x01010272\)=/) {
          if ($0 !~ /^[[:space:]]*A:[[:space:]]+(http:\/\/schemas\.android\.com\/apk\/res\/)?android:testOnly\(0x01010272\)=(false|\(type 0x12\)0x0+)[[:space:]]*$/) {
            test_only_bad++
          }
        }
        next
      }
      END {
        if (manifest_count != 1 || other_root != 0 || app_count != 1) {
          print "must contain exactly one <application> element under <manifest>."
          exit 1
        }
        if (debuggable_bad != 0) {
          print "sets android:debuggable to a non-false value on <application>."
          exit 1
        }
        if (test_only_bad != 0) {
          print "sets android:testOnly to a non-false value on <application>."
          exit 1
        }
        if (allow_backup_false != 1 || allow_backup_bad != 0) {
          print "does not explicitly set android:allowBackup=\"false\" on <application>."
          exit 1
        }
        exit 0
      }
    ')"; then
        printf '%s\n' "$err" >&2
        return 1
    fi
}

run_self_test() {
    local passed=0 failed=0
    assert_manifest_pass() {
        local name="$1" out
        if out="$(check_manifest_xmltree 2>&1)"; then
            passed=$((passed + 1))
        else
            echo "FAIL [sign-release-apks --self-test] expected PASS for '${name}', got: ${out}" >&2
            failed=$((failed + 1))
        fi
    }
    assert_manifest_fail() {
        local name="$1"
        if check_manifest_xmltree >/dev/null 2>&1; then
            echo "FAIL [sign-release-apks --self-test] expected FAIL for '${name}', but passed." >&2
            failed=$((failed + 1))
        else
            passed=$((passed + 1))
        fi
    }

    assert_manifest_pass "aapt2 35.0.0 textual boolean with full URI" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=18)
  E: manifest (line=18)
    A: package="io.github.wmdanor.keepasswm" (Raw: "io.github.wmdanor.keepasswm")
      E: queries (line=20)
          E: package (line=23)
            A: http://schemas.android.com/apk/res/android:name(0x01010003)="com.android.chrome" (Raw: "com.android.chrome")
      E: application (line=109)
        A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=false
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=false
          E: activity (line=115)
            A: http://schemas.android.com/apk/res/android:exported(0x01010010)=true
EOF

    assert_manifest_pass "aapt2 short android prefix with omitted debuggable" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: android:allowBackup(0x01010280)=false
EOF

    assert_manifest_pass "legacy aapt typed hex false (2-space indent)" <<'EOF'
N: android=http://schemas.android.com/apk/res/android
  E: manifest (line=2)
    E: application (line=10)
      A: android:allowBackup(0x01010280)=(type 0x12)0x0
      E: activity (line=12)
EOF

    assert_manifest_pass "legacy typed hex false with full URI and explicit debuggable/testOnly false" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=(type 0x12)0x0
        A: http://schemas.android.com/apk/res/android:testOnly(0x01010272)=(type 0x12)0x00000000
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=(type 0x12)0x0
EOF

    assert_manifest_fail "allowBackup=true (aapt2 35.0.0)" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=true
EOF

    assert_manifest_fail "allowBackup=(type 0x12)0xffffffff (legacy true)" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: android:allowBackup(0x01010280)=(type 0x12)0xffffffff
EOF

    assert_manifest_fail "allowBackup=(type 0x12)0x01 (non-zero hex prefix trap)" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: android:allowBackup(0x01010280)=(type 0x12)0x01
EOF

    assert_manifest_fail "allowBackup string literal instead of boolean" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)="false" (Raw: "false")
EOF

    assert_manifest_fail "allowBackup resource reference instead of literal false" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=@0x7f050001
EOF

    assert_manifest_fail "missing allowBackup attribute" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=false
EOF

    assert_manifest_fail "allowBackup=false on child activity instead of application" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
          E: activity (line=10)
            A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=false
EOF

    assert_manifest_fail "allowBackup=false inside spoofed nested application element" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
          E: activity (line=10)
              E: application (line=11)
                A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=false
EOF

    assert_manifest_fail "spoofed allowBackup substring inside string attribute value" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:label(0x01010001)="android:allowBackup(0x01010280)=false" (Raw: "android:allowBackup(0x01010280)=false")
EOF

    assert_manifest_fail "duplicate allowBackup attributes (false and true)" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=false
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=true
EOF

    assert_manifest_fail "duplicate application elements" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=false
      E: application (line=20)
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=true
EOF

    assert_manifest_fail "debuggable=true (aapt2 35.0.0)" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=true
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=false
EOF

    assert_manifest_fail "debuggable=(type 0x12)0xffffffff (legacy true)" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff
        A: android:allowBackup(0x01010280)=(type 0x12)0x0
EOF

    assert_manifest_fail "testOnly=true on application" <<'EOF'
N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:testOnly(0x01010272)=true
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=false
EOF

    assert_manifest_fail "empty manifest output" <<'EOF'
EOF

    if [[ "$failed" -ne 0 ]]; then
        echo "FAIL [sign-release-apks --self-test]: ${failed} failed, ${passed} passed." >&2
        return 1
    fi
    echo "OK [sign-release-apks --self-test]: ${passed}/${passed} manifest validation cases passed."
}

if [[ $# -eq 1 && "$1" == "--self-test" ]]; then
    run_self_test
    exit $?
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
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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

# Check everything before the key is written to disk.
VERSION_NAME=""
VERSION_CODE=""
check_apk() {
    local apk="$1" package="$2" is_nonet="$3" badging pattern perms manifest_xml manifest_err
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
    # Require android:allowBackup="false" and non-debuggable/non-testOnly on <application>.
    manifest_xml="$("$BUILD_TOOLS/aapt2" dump xmltree --file AndroidManifest.xml "$apk")"
    if ! manifest_err="$(check_manifest_xmltree <<<"$manifest_xml" 2>&1)"; then
        die "$apk $manifest_err"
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
