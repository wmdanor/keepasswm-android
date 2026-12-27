#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# shellcheck source=env.sh
source "$SCRIPT_DIR/env.sh"
# shellcheck source=keepasswm-core.env
source "$SCRIPT_DIR/keepasswm-core.env"

CORE_BUILD_ROOT="$REPO_ROOT/build/keepasswm-core"
CORE_SRC_DIR="$CORE_BUILD_ROOT/src"
CORE_TARGET_DIR="$CORE_BUILD_ROOT/target"
CORE_HOST_DIR="$CORE_BUILD_ROOT/host"
CORE_ANDROID_DIR="$CORE_BUILD_ROOT/android"

usage() {
    cat <<'EOF'
Usage: scripts/dev/build-core.sh <command> [options]

Fetches, cryptographically verifies, and compiles the pinned wmdanor/keepasswm-core
Rust FFI library from source (never committing compiled .so binaries).

Commands:
  fetch                               Fetch and verify the pinned keepasswm-core commit
  toolchain                           Fetch source and ensure pinned Rust toolchain is installed
  host                                Build host shared library for dotnet test
  android [--abi <abi> | --all-abis]  Build Android .so library/libraries via cargo-ndk
                                      with 16 KB ELF page alignment verification
                                      (default ABI: arm64-v8a; accepts Android ABIs or
                                      .NET RIDs like android-arm64 / android-x64)
  verify-16kb <so-path>...            Verify ELF PT_LOAD p_align >= 16384 (0x4000)
  verify-apk <apk> [--expected-abi <abi>]...
                                      Verify APK contains lib/<abi>/libkeepasswm_core.so
                                      with 16 KB ELF page alignment
EOF
}

verify_source_tree() {
    local src_dir="$1"
    if [[ ! -d "$src_dir/.git" ]]; then
        return 1
    fi

    local head_sha tree_sha dirty actual_sha256
    head_sha="$(git -C "$src_dir" rev-parse HEAD 2>/dev/null || true)"
    if [[ "$head_sha" != "$KEEPASSWM_CORE_COMMIT" ]]; then
        return 1
    fi

    tree_sha="$(git -C "$src_dir" rev-parse 'HEAD^{tree}' 2>/dev/null || true)"
    if [[ "$tree_sha" != "$KEEPASSWM_CORE_TREE" ]]; then
        return 1
    fi

    dirty="$(git -C "$src_dir" status --porcelain 2>/dev/null || echo dirty)"
    if [[ -n "$dirty" ]]; then
        return 1
    fi

    actual_sha256="$(python3 - "$src_dir" <<'PY'
import hashlib, os, subprocess, sys
root = sys.argv[1]
files = subprocess.check_output(["git", "-C", root, "ls-files", "-z"]).split(b"\0")
files = sorted(f for f in files if f)
h = hashlib.sha256()
for rel in files:
    full = os.path.join(root, rel.decode("utf-8"))
    with open(full, "rb") as fh:
        file_hash = hashlib.sha256(fh.read()).hexdigest().encode("ascii")
    h.update(rel + b"\0" + file_hash + b"\n")
print(h.hexdigest())
PY
)"
    if [[ "$actual_sha256" != "$KEEPASSWM_CORE_SOURCE_SHA256" ]]; then
        echo "Error: keepasswm-core source SHA-256 mismatch (expected $KEEPASSWM_CORE_SOURCE_SHA256, got $actual_sha256)." >&2
        return 1
    fi
    return 0
}

fetch_core() {
    if verify_source_tree "$CORE_SRC_DIR"; then
        echo "==> keepasswm-core source verified at ${KEEPASSWM_CORE_COMMIT:0:12} (SHA-256 OK)."
        return 0
    fi

    echo "==> Fetching pinned keepasswm-core (${KEEPASSWM_CORE_COMMIT:0:12})..."
    rm -rf "$CORE_SRC_DIR"
    mkdir -p "$CORE_SRC_DIR"
    git init -q "$CORE_SRC_DIR"

    local fetched="false"
    local local_candidate="${KEEPASSWM_CORE_LOCAL_REPO:-$REPO_ROOT/../keepasswm-core}"
    if [[ -d "$local_candidate/.git" ]] && git -C "$local_candidate" cat-file -e "${KEEPASSWM_CORE_COMMIT}^{commit}" 2>/dev/null; then
        echo "    Fetching exact commit from local repository: $local_candidate"
        git -C "$CORE_SRC_DIR" fetch -q --depth 1 "$local_candidate" "$KEEPASSWM_CORE_COMMIT"
        fetched="true"
    fi

    if [[ "$fetched" != "true" ]]; then
        echo "    Fetching exact commit from $KEEPASSWM_CORE_REPO"
        git -C "$CORE_SRC_DIR" fetch -q --depth 1 "$KEEPASSWM_CORE_REPO" "$KEEPASSWM_CORE_COMMIT"
    fi

    git -C "$CORE_SRC_DIR" checkout -q --detach FETCH_HEAD

    if ! verify_source_tree "$CORE_SRC_DIR"; then
        echo "Error: fetched keepasswm-core failed cryptographic verification!" >&2
        rm -rf "$CORE_SRC_DIR"
        exit 1
    fi
    echo "==> keepasswm-core source verified at ${KEEPASSWM_CORE_COMMIT} (tree ${KEEPASSWM_CORE_TREE:0:12}, SHA-256 OK)."
}

read_toolchain_channel() {
    python3 - "$CORE_SRC_DIR/rust-toolchain.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as fh:
    data = tomllib.load(fh)
channel = data.get("toolchain", {}).get("channel", "")
if not channel:
    sys.exit("Missing toolchain.channel in rust-toolchain.toml")
print(channel)
PY
}

ensure_rust_toolchain() {
    if ! command -v cargo >/dev/null 2>&1; then
        echo "Error: cargo is not installed or not on PATH." >&2
        exit 1
    fi

    CORE_TOOLCHAIN="$(read_toolchain_channel)"
    if command -v rustup >/dev/null 2>&1; then
        if ! rustup toolchain list | awk '{print $1}' | grep -q "^${CORE_TOOLCHAIN}\b"; then
            echo "==> Installing pinned Rust toolchain ${CORE_TOOLCHAIN}..."
            rustup toolchain install "$CORE_TOOLCHAIN" --profile minimal --no-self-update
        fi
        export RUSTUP_TOOLCHAIN="$CORE_TOOLCHAIN"
    fi
}

host_lib_name() {
    case "$(uname -s)" in
        Darwin) echo "libkeepasswm_core.dylib" ;;
        *) echo "libkeepasswm_core.so" ;;
    esac
}

build_host() {
    fetch_core
    ensure_rust_toolchain

    local lib_name stamp_file expected_stamp
    lib_name="$(host_lib_name)"
    mkdir -p "$CORE_HOST_DIR"
    stamp_file="$CORE_HOST_DIR/.build-stamp"
    expected_stamp="commit=${KEEPASSWM_CORE_COMMIT} sha256=${KEEPASSWM_CORE_SOURCE_SHA256} toolchain=${CORE_TOOLCHAIN} host=$(uname -sm)"

    if [[ -f "$CORE_HOST_DIR/$lib_name" && -f "$stamp_file" ]] && [[ "$(cat "$stamp_file")" == "$expected_stamp" ]]; then
        echo "==> Host $lib_name is up to date (${KEEPASSWM_CORE_COMMIT:0:12})."
        return 0
    fi

    echo "==> Building host keepasswm_core (${CORE_TOOLCHAIN}, release, --locked)..."
    CARGO_TARGET_DIR="$CORE_TARGET_DIR" \
        cargo build \
            --manifest-path "$CORE_SRC_DIR/Cargo.toml" \
            -p keepasswm-core-ffi \
            --release \
            --locked

    local built_lib="$CORE_TARGET_DIR/release/$lib_name"
    if [[ ! -f "$built_lib" ]]; then
        echo "Error: expected host library not found at $built_lib" >&2
        exit 1
    fi

    cp -f "$built_lib" "$CORE_HOST_DIR/$lib_name"
    printf '%s\n' "$expected_stamp" > "$stamp_file"
    ls -lh "$CORE_HOST_DIR/$lib_name"
}

find_readelf() {
    if command -v readelf >/dev/null 2>&1; then
        command -v readelf
        return 0
    fi
    if command -v llvm-readelf >/dev/null 2>&1; then
        command -v llvm-readelf
        return 0
    fi
    if [[ -n "${ANDROID_NDK_ROOT:-}" ]]; then
        local ndk_readelf
        ndk_readelf="$(find "$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt" -maxdepth 3 -name llvm-readelf 2>/dev/null | head -n 1 || true)"
        if [[ -n "$ndk_readelf" ]]; then
            echo "$ndk_readelf"
            return 0
        fi
    fi
    echo "Error: neither readelf nor llvm-readelf found for 16 KB ELF alignment check." >&2
    exit 1
}

verify_elf_16kb() {
    if [[ $# -eq 0 ]]; then
        echo "Error: verify-16kb requires at least one .so path." >&2
        exit 2
    fi

    local readelf_bin
    readelf_bin="$(find_readelf)"

    python3 - "$readelf_bin" "$@" <<'PY'
import subprocess, sys

readelf_bin = sys.argv[1]
paths = sys.argv[2:]
MIN_ALIGN = 16384  # 16 KB (0x4000)

for path in paths:
    out = subprocess.check_output([readelf_bin, "-lW", path], text=True)
    load_aligns = []
    for line in out.splitlines():
        parts = line.strip().split()
        if parts and parts[0] == "LOAD":
            align_token = parts[-1]
            align_val = int(align_token, 0)
            load_aligns.append(align_val)
    if not load_aligns:
        sys.exit(f"FAIL [16KB check]: no PT_LOAD segments found in {path}")
    bad = [a for a in load_aligns if a < MIN_ALIGN or (a % MIN_ALIGN) != 0]
    if bad:
        sys.exit(
            f"FAIL [16KB check]: {path} has PT_LOAD alignment not 16 KB aligned: "
            + ", ".join(hex(a) for a in load_aligns)
        )
    print(
        f"OK [16KB check]: {path} ({len(load_aligns)} PT_LOAD segments, "
        + "aligns=" + ",".join(hex(a) for a in load_aligns) + ")"
    )
PY
}

normalize_abi() {
    case "$1" in
        arm64-v8a|android-arm64) echo "arm64-v8a" ;;
        armeabi-v7a|android-arm) echo "armeabi-v7a" ;;
        x86|android-x86) echo "x86" ;;
        x86_64|android-x64) echo "x86_64" ;;
        *)
            echo "Error: unsupported Android ABI/RID '$1'." >&2
            exit 2
            ;;
    esac
}

abi_to_rust_target() {
    case "$1" in
        arm64-v8a) echo "aarch64-linux-android" ;;
        armeabi-v7a) echo "armv7-linux-androideabi" ;;
        x86) echo "i686-linux-android" ;;
        x86_64) echo "x86_64-linux-android" ;;
        *)
            echo "Error: unsupported Android ABI '$1'." >&2
            exit 2
            ;;
    esac
}

ensure_cargo_ndk() {
    local current_ver=""
    if command -v cargo-ndk >/dev/null 2>&1; then
        current_ver="$(cargo-ndk --version 2>/dev/null | awk '{print $2}' || true)"
    fi
    if [[ "$current_ver" == "$KEEPASSWM_CORE_CARGO_NDK_VERSION" ]]; then
        return 0
    fi

    echo "==> Installing pinned cargo-ndk ${KEEPASSWM_CORE_CARGO_NDK_VERSION}..."
    cargo install --locked cargo-ndk --version "$KEEPASSWM_CORE_CARGO_NDK_VERSION"
}

build_android() {
    local abis=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --abi)
                if [[ $# -lt 2 ]]; then
                    echo "Error: --abi requires an argument." >&2
                    exit 2
                fi
                abis+=("$(normalize_abi "$2")")
                shift 2
                ;;
            --all-abis)
                abis=("arm64-v8a" "armeabi-v7a" "x86" "x86_64")
                shift
                ;;
            *)
                echo "Error: unknown option for android command: $1" >&2
                exit 2
                ;;
        esac
    done

    if [[ "${#abis[@]}" -eq 0 ]]; then
        abis=("arm64-v8a")
    fi

    # Deduplicate while preserving order
    local unique_abis=()
    local seen=" "
    for abi in "${abis[@]}"; do
        if [[ "$seen" != *" $abi "* ]]; then
            unique_abis+=("$abi")
            seen="${seen}${abi} "
        fi
    done

    fetch_core
    ensure_rust_toolchain

    local missing_abis=()
    for abi in "${unique_abis[@]}"; do
        local out_so="$CORE_ANDROID_DIR/$abi/libkeepasswm_core.so"
        local stamp_file="$CORE_ANDROID_DIR/$abi/.build-stamp"
        local expected_stamp="commit=${KEEPASSWM_CORE_COMMIT} sha256=${KEEPASSWM_CORE_SOURCE_SHA256} toolchain=${CORE_TOOLCHAIN} api=${KEEPASSWM_CORE_ANDROID_API_LEVEL} abi=${abi}"
        if [[ -f "$out_so" && -f "$stamp_file" ]] && [[ "$(cat "$stamp_file")" == "$expected_stamp" ]]; then
            echo "==> Android $abi libkeepasswm_core.so is up to date (${KEEPASSWM_CORE_COMMIT:0:12})."
            verify_elf_16kb "$out_so"
        else
            missing_abis+=("$abi")
        fi
    done

    if [[ "${#missing_abis[@]}" -eq 0 ]]; then
        return 0
    fi

    if [[ -z "${ANDROID_NDK_ROOT:-}" || ! -d "${ANDROID_NDK_ROOT:-}" ]]; then
        echo "Error: ANDROID_NDK_ROOT is not set or does not exist. Install Android NDK 28.2+ and set ANDROID_NDK_ROOT." >&2
        exit 1
    fi

    ensure_cargo_ndk

    if command -v rustup >/dev/null 2>&1; then
        for abi in "${missing_abis[@]}"; do
            local rust_target
            rust_target="$(abi_to_rust_target "$abi")"
            rustup target add --toolchain "$CORE_TOOLCHAIN" "$rust_target"
        done
    fi

    mkdir -p "$CORE_ANDROID_DIR"

    for abi in "${missing_abis[@]}"; do
        echo "==> Building Android $abi libkeepasswm_core.so via cargo-ndk (API ${KEEPASSWM_CORE_ANDROID_API_LEVEL}, 16 KB page alignment)..."
        (
            cd "$CORE_SRC_DIR"
            CARGO_TARGET_DIR="$CORE_TARGET_DIR" \
            ANDROID_NDK_HOME="$ANDROID_NDK_ROOT" \
            CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
            CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
            CARGO_TARGET_I686_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
            CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
            cargo ndk \
                --platform "$KEEPASSWM_CORE_ANDROID_API_LEVEL" \
                -t "$abi" \
                -o "$CORE_ANDROID_DIR" \
                build --release --locked -p keepasswm-core-ffi
        )

        local out_so="$CORE_ANDROID_DIR/$abi/libkeepasswm_core.so"
        if [[ ! -f "$out_so" ]]; then
            echo "Error: expected Android shared library not found at $out_so" >&2
            exit 1
        fi

        verify_elf_16kb "$out_so"

        local stamp_file="$CORE_ANDROID_DIR/$abi/.build-stamp"
        printf 'commit=%s sha256=%s toolchain=%s api=%s abi=%s\n' \
            "$KEEPASSWM_CORE_COMMIT" "$KEEPASSWM_CORE_SOURCE_SHA256" "$CORE_TOOLCHAIN" \
            "$KEEPASSWM_CORE_ANDROID_API_LEVEL" "$abi" > "$stamp_file"
        ls -lh "$out_so"
    done
}

verify_apk() {
    if [[ $# -lt 1 ]]; then
        echo "Error: verify-apk requires <apk-path>." >&2
        exit 2
    fi

    local apk_path="$1"
    shift
    local expected_abis=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --expected-abi)
                if [[ $# -lt 2 ]]; then
                    echo "Error: --expected-abi requires an argument." >&2
                    exit 2
                fi
                expected_abis+=("$(normalize_abi "$2")")
                shift 2
                ;;
            *)
                echo "Error: unknown option for verify-apk: $1" >&2
                exit 2
                ;;
        esac
    done

    if [[ "${#expected_abis[@]}" -eq 0 ]]; then
        expected_abis=("arm64-v8a")
    fi

    if [[ ! -f "$apk_path" ]]; then
        echo "Error: APK not found at $apk_path" >&2
        exit 1
    fi

    _VERIFY_APK_TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "${_VERIFY_APK_TMP_DIR:-}"' EXIT

    local extracted_paths=()
    for abi in "${expected_abis[@]}"; do
        local entry="lib/${abi}/libkeepasswm_core.so"
        local out_file="$_VERIFY_APK_TMP_DIR/${abi}_libkeepasswm_core.so"
        python3 - "$apk_path" "$entry" "$out_file" <<'PY'
import sys, zipfile

apk_path, entry, out_file = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(apk_path, "r") as zf:
    try:
        info = zf.getinfo(entry)
    except KeyError:
        sys.exit(f"FAIL [verify-apk]: {apk_path} is missing {entry}")
    if info.file_size <= 0:
        sys.exit(f"FAIL [verify-apk]: {entry} in {apk_path} is empty")
    with zf.open(info, "r") as src, open(out_file, "wb") as dst:
        dst.write(src.read())
    print(f"OK [verify-apk]: {apk_path} contains {entry} ({info.file_size} bytes)")
PY
        extracted_paths+=("$out_file")
    done

    verify_elf_16kb "${extracted_paths[@]}"
}

CMD="${1:-}"
if [[ -z "$CMD" || "$CMD" == "-h" || "$CMD" == "--help" ]]; then
    usage
    exit 0
fi
shift

case "$CMD" in
    fetch)
        fetch_core
        ;;
    toolchain)
        fetch_core
        ensure_rust_toolchain
        if [[ -n "${GITHUB_ENV:-}" ]]; then
            echo "RUSTUP_TOOLCHAIN=${CORE_TOOLCHAIN}" >> "$GITHUB_ENV"
        fi
        echo "==> Active Rust toolchain ready: ${CORE_TOOLCHAIN}"
        ;;
    host)
        build_host
        ;;
    android)
        build_android "$@"
        ;;
    verify-16kb)
        verify_elf_16kb "$@"
        ;;
    verify-apk)
        verify_apk "$@"
        ;;
    *)
        echo "Error: unknown command '$CMD'." >&2
        usage >&2
        exit 2
        ;;
esac
