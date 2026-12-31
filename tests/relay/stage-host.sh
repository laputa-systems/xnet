#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
xsh=${XNET_XSH:-/xsh}
tools=$(dirname "$xsh")
base=${XNET_RELAY_TEST_DIR:-$root/.work/tmp}
mkdir -p "$base"
work=$(mktemp -d "$base/relay-stage-XXXXXX")
cleanup() { rm -rf "$work"; }
on_signal() {
  cleanup
  trap - EXIT "$1"
  kill -s "$1" "$$"
}
trap cleanup EXIT
trap 'on_signal HUP' HUP
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
mkdir "$work/bin" "$work/existing" "$work/existing/repo"
printf '%s\n' sentinel > "$work/existing/repo/keep"
printf '%s\n' nonexecutable > "$work/noexec"
ln -s noexec "$work/symlink"
cat > "$work/bin/ssh" <<'EOF'
#!/bin/sh
set -eu
script=$(cat)
case "$script" in
  *'rustup run stable'*) printf '%s\n' 'rustc test' 'cargo test' ;;
  *'invalid relay binary'*) printf '%s\n' "$script" | sh ;;
  *) exit 2 ;;
esac
EOF
chmod +x "$work/bin/ssh"
PATH="$work/bin:$PATH"
export PATH
cd "$root"
run_host() {
  "$xsh" dev/n6/goodput/run-host.xsh --allow-dirty --host test --tools "$tools" \
    --bin "$xsh" --stage "$1" --relay-bin "$2"
}
for relay in "$work/missing" "$work/noexec" "$work/symlink"; do
  if run_host "$work/new" "$relay" > "$work/result" 2>&1; then exit 1; fi
  test ! -e "$work/new"
  grep -F 'invalid relay binary' "$work/result" >/dev/null
done
if run_host "$work/existing" "$xsh" > "$work/result" 2>&1; then exit 1; fi
grep -F 'relay stage already exists' "$work/result" >/dev/null
sentinel=$(cat "$work/existing/repo/keep")
test "$sentinel" = sentinel
if run_host "$work/new" "$xsh" > "$work/result" 2>&1; then exit 1; fi
grep -F 'image inspect failed' "$work/result" >/dev/null
cmp "$xsh" "$work/new/relay-bin"
test -d "$work/new/repo" && test -d "$work/new/out"
printf '%s\n' 'relay host staging: invalid and existing paths rejected; fresh copy verified'
