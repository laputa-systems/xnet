# Shared pinned inputs and host helpers for the N5 deployed-closure
# measurement drivers (dev/n5/closure/closure-size.sh and idle-memory.sh).
# Measurement only: qualification_claim=false. Lab-only; containers run with
# --network none and loopback binds; no host routes, DNS or public endpoints.

release=12ec751eb459b63b7dc98f3336f4f07507a530ba
case_id=N5-E-BENCH-002
size_target_bytes=2097152
memory_target_bytes=5242880

xsh_darwin_sha=e8b9e337bd7b75e2fe2e7a88faad4620fb7ffe444a32af971cbd27a743ea70a7
xsht_darwin_sha=4cbf6c90eb7f52387f64d04b65e798ab46dfdb820b69b569ef727bce8151b2ef
xsh_arm64_sha=bdf6f05f73173a90b2373b4a9ed38139b482fdeca7a2f023bfbc199a81f71fc4
xsht_arm64_sha=bb43e7e602e778744f8db3bfb1c8f7b28a3a670013f89e9556f4528820ff29c9
xsh_x86_64_sha=b45f096f9ef065e94fb0ab8650437fc42a529ec2dfc43b5434a0268946285dfa
xsht_x86_64_sha=611766bed8f86dac0ed4cc156fe37b1f6f015eb1e4c4c3ead9c1824285f7f807

# Digests recorded in dev/n5/native/receipts/ for the same source and image
# tags; checked and reported (never assumed) by the inside scripts.
native_keytool_sha_darwin=c2b9452c759e6121277b2228426f807e62ffb115e40ae9d0e26de7af4cbc6614
native_adapter_sha_darwin=9b6fbb5ecdde98d3d9c1f5a8f171a47174715865370106ea40def71ab20f09b0
native_keytool_sha_arm64=969859b8cb3ab36cea8ecdf692ec798ee8483180fc2029529a22f796d9e96967
native_adapter_sha_arm64=6f093ade18f60b2eac0ba977c0c716e6b190d1e8c5b1af6884215d5c09806c97
native_keytool_sha_x86_64=2c8930406771775cb215cb4c869db5fffb7d8c8b0e8f9c50630a1713aa5f6a77
native_adapter_sha_x86_64=967ed89f50763cbf2a01746942b9286e636e9a47953b424de6103ae4cba1f81b

host=${XNET_HOST:-threadripper}
arm64_image=${XNET_ARM_IMAGE:-xnet-netns:alpine3.25-n3-arm64}
x86_64_image=${XNET_X86_IMAGE:-xnet-netns:alpine3.25-n3}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

file_bytes() {
    count=$(wc -c <"$1")
    printf '%s\n' "${count##* }"
}

die() {
    printf '%s: %s\n' "${0##*/}" "$*" >&2
    exit 3
}

require_file() {
    if [ ! -e "$1" ]; then
        die "missing $2 at $1"
    fi
}

require_digest() {
    require_file "$1" "$3"
    actual=$(sha256_file "$1")
    if [ "$actual" != "$2" ]; then
        die "$3 digest mismatch at $1: expected $2 actual $actual"
    fi
}

resolve_tools() {
    git_dir=$(git -C "$repo" rev-parse --git-common-dir)
    case "$git_dir" in
    /*) ;;
    *) git_dir="$repo/$git_dir" ;;
    esac
    main_root=$(CDPATH='' cd -- "$(dirname -- "$git_dir")" && pwd)
    darwin_tools=${XNET_DARWIN_TOOLS:-$main_root/.work/tools/release-$release}
    arm64_tools=${XNET_ARM_TOOLS:-$main_root/.work/tools-12ec-arm64}
    x86_64_tools=${XNET_X86_TOOLS:-/home/josh/repos/boss/.work/tmp/xnet-n4b-tools/release-$release}
}

require_clean_source() {
    source_commit=$(git -C "$repo" rev-parse HEAD)
    tracked_dirty=$(git -C "$repo" status --porcelain --untracked-files=no)
    if [ -n "$tracked_dirty" ] && [ "${XNET_ALLOW_DIRTY:-0}" != 1 ]; then
        die "tracked files modified; commit or set XNET_ALLOW_DIRTY=1"
    fi
}

stage_repo_snapshot() {
    src_repo=$1
    dest=$2
    rm -rf "$dest"
    mkdir -p "$dest"
    COPYFILE_DISABLE=1 tar --no-xattrs --exclude='./.work' --exclude='./.git' --exclude='._*' -cf - -C "$src_repo" . |
        tar xf - -C "$dest"
    if [ ! -s "$dest/xsht-config.ini" ] || [ -e "$dest/.work" ] || [ -e "$dest/.git" ]; then
        die "staged repo snapshot is incomplete or contains .work/.git"
    fi
    appledouble=$(find "$dest" -name '._*' | wc -l | tr -d ' ')
    if [ "$appledouble" != 0 ]; then
        die "staged repo snapshot contains $appledouble AppleDouble files"
    fi
}

write_src_bundle() {
    src_repo=$1
    outdir=$2
    mkdir -p "$outdir"
    git -C "$src_repo" ls-files src | LC_ALL=C sort > "$outdir/src-files.txt"
    git -C "$src_repo" archive --format=tar HEAD src > "$outdir/src.tar"
    printf 'src_files_count=%s\n' "$(wc -l <"$outdir/src-files.txt" | tr -d ' ')"
    printf 'src_tar_bytes=%s\n' "$(file_bytes "$outdir/src.tar")"
    printf 'src_tar_sha256=%s\n' "$(sha256_file "$outdir/src.tar")"
}

prepare_macos() {
    require_digest "$darwin_tools/xsh" "$xsh_darwin_sha" "darwin xsh"
    require_digest "$darwin_tools/xsht" "$xsht_darwin_sha" "darwin xsht"
}

prepare_arm64() {
    scratch=$1
    require_digest "$arm64_tools/xsh" "$xsh_arm64_sha" "arm64 xsh"
    require_digest "$arm64_tools/xsht" "$xsht_arm64_sha" "arm64 xsht"
    rm -rf "$scratch/tools-arm64" "$scratch/repo-arm64"
    mkdir -p "$scratch/tools-arm64" "$scratch/repo-arm64"
    cp -L "$arm64_tools/xsh" "$scratch/tools-arm64/xsh"
    cp -L "$arm64_tools/xsht" "$scratch/tools-arm64/xsht"
    chmod 755 "$scratch/tools-arm64/xsh" "$scratch/tools-arm64/xsht"
    require_digest "$scratch/tools-arm64/xsh" "$xsh_arm64_sha" "staged arm64 xsh"
    require_digest "$scratch/tools-arm64/xsht" "$xsht_arm64_sha" "staged arm64 xsht"
    stage_repo_snapshot "$repo" "$scratch/repo-arm64"
    img_line=$(docker image inspect "$arm64_image" --format '{{.Id}} {{.Architecture}} {{.Os}}' 2>/dev/null || true)
    case "$img_line" in
    "sha256:"*" arm64 linux") ;;
    *) die "local image $arm64_image missing or not linux/arm64: [$img_line]" ;;
    esac
    arm64_img_line=$img_line
}

prepare_x86_64() {
    scratch=$1
    remote_stage=${XNET_STAGE:-/home/josh/repos/boss/.work/tmp/xnet-closure}
    if ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" true 2>/dev/null; then
        die "cannot ssh to $host"
    fi
    digests=$(ssh -o BatchMode=yes "$host" "set -eu; test -x '$x86_64_tools/xsh' && test -x '$x86_64_tools/xsht' && sha256sum '$x86_64_tools/xsh' '$x86_64_tools/xsht' | cut -d' ' -f1")
    remote_xsh=$(printf '%s\n' "$digests" | sed -n '1p')
    remote_xsht=$(printf '%s\n' "$digests" | sed -n '2p')
    if [ "$remote_xsh" != "$xsh_x86_64_sha" ] || [ "$remote_xsht" != "$xsht_x86_64_sha" ]; then
        die "remote tool digest mismatch: xsh=$remote_xsh xsht=$remote_xsht"
    fi
    img_line=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$x86_64_image' --format '{{.Id}} {{.Architecture}} {{.Os}}'" 2>/dev/null || true)
    case "$img_line" in
    "sha256:"*" amd64 linux") ;;
    *) die "remote image $x86_64_image missing or not linux/amd64 on $host: [$img_line]" ;;
    esac
    x86_64_img_line=$img_line
    rm -rf "$scratch/repo-x86_64"
    mkdir -p "$scratch/repo-x86_64"
    stage_repo_snapshot "$repo" "$scratch/repo-x86_64"
    ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$remote_stage'; mkdir -p '$remote_stage/repo' '$remote_stage/input'"
    COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$scratch/repo-x86_64" . |
        ssh -o BatchMode=yes "$host" "tar xf - -C '$remote_stage/repo'"
}

push_file_remote() {
    local_path=$1
    remote_path=$2
    ssh -o BatchMode=yes "$host" "cat > '$remote_path'" <"$local_path"
}

run_arm64_container() {
    # Args: bodyfile inside_script input_dir (mounted read-only at /input; the
    # container's /work is ephemeral inside the container, so nothing is
    # written to host mounts except this driver's own local scratch).
    body=$1
    inside=$2
    input_dir=$3
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --platform linux/arm64 \
        -e XNET_TARGET=arm64-linux-musl \
        -e XNET_IMAGE_NAME="$arm64_image" \
        -e XNET_IMAGE_ID="${arm64_img_line%% *}" \
        -e XNET_REPO=/xnet -e XNET_WORK=/work \
        -e XNET_XSH=/tools/xsh -e XNET_XSHT=/tools/xsht \
        -e XNET_SRC_FILES=/input/src-files.txt -e XNET_SRC_TAR=/input/src.tar \
        -e XNET_EXPECT_XSH_SHA256="$xsh_arm64_sha" \
        -e XNET_EXPECT_XSHT_SHA256="$xsht_arm64_sha" \
        -e XNET_EXPECT_KEYTOOL_SHA256="$native_keytool_sha_arm64" \
        -e XNET_EXPECT_ADAPTER_SHA256="$native_adapter_sha_arm64" \
        -v "$scratch/repo-arm64:/xnet:ro" -v "$scratch/tools-arm64:/tools:ro" -v "$input_dir:/input:ro" \
        "$arm64_image" sh "/xnet/dev/n5/closure/$inside" >"$body" 2>&1
}

run_x86_64_container() {
    # Args: bodyfile inside_script input_dir_remote (mounted read-only at
    # /input; remote work is the container's ephemeral /work).
    body=$1
    inside=$2
    input_dir_remote=$3
    ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
        -e XNET_TARGET=x86_64-linux-musl \
        -e XNET_IMAGE_NAME='$x86_64_image' \
        -e XNET_IMAGE_ID='${x86_64_img_line%% *}' \
        -e XNET_REPO=/xnet -e XNET_WORK=/work \
        -e XNET_XSH=/tools/xsh -e XNET_XSHT=/tools/xsht \
        -e XNET_SRC_FILES=/input/src-files.txt -e XNET_SRC_TAR=/input/src.tar \
        -e XNET_EXPECT_XSH_SHA256='$xsh_x86_64_sha' \
        -e XNET_EXPECT_XSHT_SHA256='$xsht_x86_64_sha' \
        -e XNET_EXPECT_KEYTOOL_SHA256='$native_keytool_sha_x86_64' \
        -e XNET_EXPECT_ADAPTER_SHA256='$native_adapter_sha_x86_64' \
        -v '$remote_stage/repo:/xnet:ro' -v '$x86_64_tools:/tools:ro' -v '$input_dir_remote:/input:ro' \
        '$x86_64_image' sh '/xnet/dev/n5/closure/$inside'" >"$body" 2>&1
}

