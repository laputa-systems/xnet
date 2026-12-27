#!/bin/sh
# Host-side driver for the xnet N4-B qualification harness.
# Stages the worktree, pinned XD checkout (git archive 5a118420), pinned usr
# files (0fea5af0) and the pinned XSH 12ec751eb Linux x86_64 pair to
# threadripper; runs dev/n4b/inside.sh in the pinned Alpine image with
# --network none --cap-drop ALL --security-opt no-new-privileges and
# /xnet,/xd,/usr-stage,/tools read-only plus /out writable; runs the
# host-side real admission section; fingerprints consumers before/after and
# copies the receipts back to dev/n4b/receipts/.
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)

missing=""
for rel in integrations/n4b/owner.xsh integrations/n4b/admit.xsh \
  integrations/n4b/host.xsh integrations/n4b/client.xsh \
  integrations/n4/pairing.xsh integrations/n4/stream.xsh integrations/n4/framing.xsh \
  integrations/n4/admission.xsh integrations/n4/continuation.xsh integrations/n4/session.xsh \
  integrations/n4/consumer.xsh native/keytool/build.sh dev/n4/synthetic/mkregistry.xsh \
  dev/n4b/inside.sh dev/n4b/host-admission.sh dev/n4b/host-tree.sh dev/n4b/fingerprint.sh \
  dev/n4b/probe.xsh dev/n4b/wire_probe.xsh; do
  if [ ! -s "$root/$rel" ]; then
    missing="$missing $rel"
  fi
done
if [ -n "$missing" ]; then
  printf 'run.sh: missing N4-B integration code:%s\n' "$missing" >&2
  printf 'run.sh: lane F integrations/n4b is not merged into %s; refusing to stage or run receipts (fail closed)\n' "$root" >&2
  exit 3
fi

host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/boss/.work/tmp/xnet-n4b-e}
tools=${XNET_TOOLS_DIR:-/home/josh/repos/boss/.work/tmp/xnet-n4b-tools/release-12ec751eb459b63b7dc98f3336f4f07507a530ba}
image=${XNET_N4B_IMAGE:-xnet-netns:alpine3.25-n3}
xd_repo=${XNET_XD_REPO:-$HOME/repos/laputa-systems/xd}
usr_repo=${XNET_USR_REPO:-$HOME/repos/usr}
xd_commit=5a11842052c047b147553ee16e42a96d885f1c93
usr_commit=0fea5af06949466ee9bc32de5c1f79682e04f90e
xsh_sha=b45f096f9ef065e94fb0ab8650437fc42a529ec2dfc43b5434a0268946285dfa
xsht_sha=611766bed8f86dac0ed4cc156fe37b1f6f015eb1e4c4c3ead9c1824285f7f807

log() { printf '%s\n' "$*"; }

commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || printf unknown)
dirty=$(git -C "$root" status --porcelain 2>/dev/null || printf unknown)
if [ -n "$dirty" ] && [ "${XNET_ALLOW_DIRTY:-0}" != 1 ]; then
  printf 'run.sh: worktree has uncommitted changes; commit them or set XNET_ALLOW_DIRTY=1\n' >&2
  exit 1
fi
source=$(git -C "$root" merge-base HEAD origin/main 2>/dev/null || printf unknown)

if ! git -C "$xd_repo" rev-parse --verify --quiet "$xd_commit^{commit}" >/dev/null 2>&1; then
  printf 'run.sh: pinned XD commit %s is not present in %s\n' "$xd_commit" "$xd_repo" >&2
  exit 3
fi
if ! git -C "$usr_repo" rev-parse --verify --quiet "$usr_commit^{commit}" >/dev/null 2>&1; then
  printf 'run.sh: pinned usr commit %s is not present in %s\n' "$usr_commit" "$usr_repo" >&2
  exit 3
fi

log "host: $host"
log "harness-commit: $commit"
log "source-commit: $source"
log "stage: $stage"
log "tools: $tools"
log "harness-image: $image"
log "pins: xd=$xd_commit usr=$usr_commit xsh=12ec751eb459b63b7dc98f3336f4f07507a530ba"

ssh -o BatchMode=yes "$host" "sh -s -- '$stage' '$tools' '$xsh_sha' '$xsht_sha'" <<'REMOTE'
set -eu
stage=$1
tools=$2
xsh_sha=$3
xsht_sha=$4
test -x "$tools/xsh"
test -x "$tools/xsht"
test "$(sha256sum "$tools/xsh" | cut -d' ' -f1)" = "$xsh_sha"
test "$(sha256sum "$tools/xsht" | cut -d' ' -f1)" = "$xsht_sha"
printf 'remote-xsh: %s\n' "$("$tools/xsh" --version 2>&1 | head -1)"
printf 'remote-xsht: %s\n' "$("$tools/xsht" --version 2>&1 | head -1)"
sudo -n rm -rf "$stage/out" 2>/dev/null || rm -rf "$stage/out"
rm -rf "$stage/repo" "$stage/xd" "$stage/usr" "$stage/scratch-host" "$stage/bin" "$stage/fp.before" "$stage/fp.after"
mkdir -p "$stage/repo" "$stage/xd" "$stage/usr" "$stage/out" "$stage/scratch-host" "$stage/bin"
chmod 777 "$stage/out"
REMOTE

image_id=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$image' --format '{{.Id}}'" 2>/dev/null || true)
if [ -z "$image_id" ]; then
  printf 'run.sh: pinned image %s is not present on %s\n' "$image" "$host" >&2
  exit 3
fi
log "image-id: $image_id"

tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root" . 2>/dev/null |
  ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/repo'"
git -C "$xd_repo" archive --format=tar "$xd_commit" |
  ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/xd'"
git -C "$usr_repo" archive --format=tar "$usr_commit" -- \
  dotfiles/base/.local/bin/agent-admit tools/sync/hosts.json docs/host-admission.md |
  ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/usr'"

ssh -o BatchMode=yes "$host" "sh -s -- '$stage' '$xd_commit' '$usr_commit'" <<'REMOTE'
set -eu
stage=$1
xd_commit=$2
usr_commit=$3
test -f "$stage/xd/xd.xsh"
test ! -e "$stage/xd/.git"
test -x "$stage/usr/dotfiles/base/.local/bin/agent-admit"
test -f "$stage/usr/tools/sync/hosts.json"
test -f "$stage/usr/docs/host-admission.md"
test -f "$stage/repo/dev/n4b/inside.sh"
admit_sha=$(sha256sum "$stage/usr/dotfiles/base/.local/bin/agent-admit" | cut -d' ' -f1)
xd_digest=$(find "$stage/xd" -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)
usr_digest=$(find "$stage/usr" -type f -exec sha256sum {} + | LC_ALL=C sort | sha256sum | cut -d' ' -f1)
printf 'staged-xd-commit: %s\n' "$xd_commit"
printf 'staged-xd-tree-digest: %s\n' "$xd_digest"
printf 'staged-usr-commit: %s\n' "$usr_commit"
printf 'staged-usr-tree-digest: %s\n' "$usr_digest"
printf 'staged-agent-admit-sha256: %s\n' "$admit_sha"
REMOTE

ssh -o BatchMode=yes "$host" "sh '$stage/repo/dev/n4b/fingerprint.sh' '$stage/usr' '$stage/xd' > '$stage/fp.before'"

docker_opts="--rm --network none --cap-drop ALL --security-opt no-new-privileges"
docker_args="$docker_opts -v $stage/repo:/xnet:ro -v $stage/xd:/xd:ro -v $stage/usr:/usr-stage:ro -v $tools:/tools:ro -v $stage/out:/out"
log "run-command: docker run $docker_args $image sh /xnet/dev/n4b/inside.sh"
set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run $docker_opts \
  -v '$stage/repo:/xnet:ro' \
  -v '$stage/xd:/xd:ro' \
  -v '$stage/usr:/usr-stage:ro' \
  -v '$tools:/tools:ro' \
  -v '$stage/out:/out' \
  -e PATH=/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  -e XNET_XSH=/tools/xsh \
  -e XNET_XSHT=/tools/xsht \
  -e XNET_RECEIPT_DIR=/out \
  -e XNET_WORK=/run/n4b \
  -e XNET_COMMIT='$commit' \
  -e XNET_SOURCE_COMMIT='$source' \
  -e XNET_IMAGE_ID='$image_id' \
  -e XNET_CONTAINER_IMAGE='$image' \
  -e XNET_DOCKER_ARGS='$docker_args' \
  -e XNET_XD_COMMIT='$xd_commit' \
  -e XNET_USR_COMMIT='$usr_commit' \
  -e XNET_XSH_SHA256_EXPECTED='$xsh_sha' \
  '$image' sh /xnet/dev/n4b/inside.sh"
container_status=$?
set -e
log "container-exit: $container_status"

ssh -o BatchMode=yes "$host" "sh -s -- '$stage'" <<'REMOTE'
set -eu
stage=$1
if [ -f "$stage/out/.tools/xnet-keytool" ]; then
  cp "$stage/out/.tools/xnet-keytool" "$stage/bin/xnet-keytool"
  chmod 755 "$stage/bin/xnet-keytool"
fi
sudo -n rm -rf "$stage/out/.tools"
REMOTE

set +e
ssh -o BatchMode=yes "$host" "sh '$stage/repo/dev/n4b/host-admission.sh' '$stage/scratch-host/n4b-host-admission.txt' '$stage/usr' '$stage/scratch-host/xdg'"
host_status=$?
set -e
log "host-admission-exit: $host_status"

set +e
ssh -o BatchMode=yes "$host" "sh '$stage/repo/dev/n4b/host-tree.sh' '$stage/scratch-host/n4b-host-tree.txt' '$stage/repo' '$stage/xd' '$stage/usr' '$tools' '$stage/bin/xnet-keytool' '$stage/scratch-host/tree'"
tree_status=$?
set -e
log "host-tree-exit: $tree_status"

set +e
ssh -o BatchMode=yes "$host" "sh -s -- '$stage'" <<'REMOTE'
set -eu
stage=$1
sh "$stage/repo/dev/n4b/fingerprint.sh" "$stage/usr" "$stage/xd" > "$stage/fp.after"
section="$stage/scratch-host/n4b-driver-fingerprint.txt"
{
  printf '== xnet N4-B driver fingerprint (threadripper host) ==\n'
  printf 'case: N4-F-NEG-002\n'
  printf 'date: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'staged_usr: %s\n' "$stage/usr"
  printf 'staged_xd: %s\n' "$stage/xd"
  printf 'before_begin\n'
  cat "$stage/fp.before"
  printf 'before_end\nafter_begin\n'
  cat "$stage/fp.after"
  printf 'after_end\n'
} > "$section"
if cmp -s "$stage/fp.before" "$stage/fp.after"; then
  printf 'result: PASS consumer fingerprint unchanged (staged usr/xd trees, HOME, consumer paths)\n' >> "$section"
  exit 0
else
  printf 'result: FAIL consumer fingerprint changed\n' >> "$section"
  diff -u "$stage/fp.before" "$stage/fp.after" >> "$section" 2>/dev/null || true
  exit 1
fi
REMOTE
fp_status=$?
set -e
log "driver-fingerprint-exit: $fp_status"

mkdir -p "$root/dev/n4b/receipts" "$root/.work/tmp"
rm -f "$root/dev/n4b/receipts/n4b-xd-session.txt" "$root/dev/n4b/receipts/n4b-invariants.txt"
if ssh -o BatchMode=yes "$host" "sudo -n chmod -R a+rX '$stage/out' 2>/dev/null || true; tar cf - -C '$stage/out' ." 2>/dev/null |
  tar xf - -C "$root/dev/n4b/receipts" 2>/dev/null; then
  log "receipts: copied from $stage/out to dev/n4b/receipts"
else
  log "receipts: copy failed or empty"
fi

append_dir="$root/.work/tmp/n4b-append"
rm -rf "$append_dir"
mkdir -p "$append_dir"
ssh -o BatchMode=yes "$host" "cat '$stage/scratch-host/n4b-host-admission.txt'" > "$append_dir/host-admission.txt" 2>/dev/null || true
ssh -o BatchMode=yes "$host" "cat '$stage/scratch-host/n4b-host-tree.txt'" > "$append_dir/host-tree.txt" 2>/dev/null || true
ssh -o BatchMode=yes "$host" "cat '$stage/scratch-host/n4b-driver-fingerprint.txt'" > "$append_dir/fingerprint.txt" 2>/dev/null || true
inv="$root/dev/n4b/receipts/n4b-invariants.txt"
if [ ! -f "$inv" ]; then
  printf '== n4b-invariants: container receipt missing ==\n' > "$inv"
fi
{
  printf '\n'
  if [ -s "$append_dir/host-admission.txt" ]; then cat "$append_dir/host-admission.txt"; fi
  printf '\n'
  if [ -s "$append_dir/host-tree.txt" ]; then cat "$append_dir/host-tree.txt"; fi
  printf '\n'
  if [ -s "$append_dir/fingerprint.txt" ]; then cat "$append_dir/fingerprint.txt"; fi
} >> "$inv"
rm -rf "$append_dir"

status=0
if [ "$container_status" -ne 0 ]; then
  status=$container_status
fi
if [ "$host_status" -ne 0 ] && [ "$status" -eq 0 ]; then
  status=$host_status
fi
if [ "$tree_status" -ne 0 ] && [ "$status" -eq 0 ]; then
  status=$tree_status
fi
if [ "$fp_status" -ne 0 ] && [ "$status" -eq 0 ]; then
  status=$fp_status
fi
log "run.sh: exit=$status (container=$container_status host-admission=$host_status host-tree=$tree_status fingerprint=$fp_status)"
exit "$status"
