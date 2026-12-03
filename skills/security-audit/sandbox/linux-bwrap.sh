#!/usr/bin/env bash
# Linux execution sandbox for the security-audit skill. It provides the five
# controls in SKILL.md, "Universal execution safety":
#
#   no external network        bwrap --unshare-all (loopback only)
#   empty allowlisted env      bwrap --clearenv plus -env NAME=VALUE only
#   read-only target/toolchain read-only binds of the target, cache, /usr
#   scratch-only writes        read-only root; scratch is the one writable bind
#   resource limits            systemd user scope (memory, tasks, CPU quota),
#                              prlimit (AS, FSIZE, NPROC, CPU), timeout, and a
#                              size-capped ext4 image mounted at scratch
#
# Usage:
#   linux-bwrap.sh mount -scratch DIR -size-mb N
#   linux-bwrap.sh umount -scratch DIR
#   linux-bwrap.sh run -target DIR -scratch DIR [-cache DIR] [-toolchain DIR]...
#       [-mem MB] [-pids N] [-cpu PCT] [-time SEC] [-fsize MB]
#       [-env NAME=VALUE]... -- COMMAND [ARG]...
#   linux-bwrap.sh selftest [-dir DIR]
#
# Inside the sandbox the target is /target, the cache /cache, and scratch
# /scratch; HOME is /scratch/home, TMPDIR and /tmp are /scratch/tmp, and PWD
# is /scratch. No other variable is set unless -env names it.
# mount and umount use sudo; run and selftest's sandboxed commands do not.
# selftest trips each control with a negative test and prints the five
# sandbox_controls booleans as JSON; a control whose test did not trip is false.
set -eu

prog=${0##*/}

die() {
  echo "$prog: $*" >&2
  exit 2
}

need_dir() {
  [ -n "$2" ] || die "$1 is required"
  [ -d "$2" ] || die "$1 $2 is not a directory"
}

real() { (cd "$1" && pwd -P); }

is_uint() { case $1 in '' | *[!0-9]*) return 1 ;; esac; }

image_of() { printf '%s.img' "${1%/}"; }

cmd_mount() {
  local scratch="" size=""
  while [ $# -gt 0 ]; do
    case $1 in
      -scratch) scratch=${2-}; shift 2 ;;
      -size-mb) size=${2-}; shift 2 ;;
      *) die "mount: unknown argument $1" ;;
    esac
  done
  need_dir -scratch "$scratch"
  is_uint "$size" && [ "$size" -ge 8 ] || die "mount: -size-mb must be an integer of at least 8"
  scratch=$(real "$scratch")
  [ -z "$(ls -A "$scratch")" ] || die "mount: $scratch is not empty"
  mountpoint -q "$scratch" && die "mount: $scratch is already a mount point"
  local image
  image=$(image_of "$scratch")
  [ ! -e "$image" ] || die "mount: $image already exists"
  local mkfs
  mkfs=$(PATH=/usr/sbin:/sbin:$PATH command -v mkfs.ext4) || die "mount: mkfs.ext4 not found"
  truncate -s "${size}M" "$image"
  "$mkfs" -q -F -m 0 -E "root_owner=$(id -u):$(id -g)" "$image" >/dev/null
  sudo mount -o loop,nosuid,nodev,noatime "$image" "$scratch"
  sudo rmdir "$scratch/lost+found" 2>/dev/null || true
  echo "mounted $image at $scratch (${size} MB)"
}

cmd_umount() {
  local scratch=""
  while [ $# -gt 0 ]; do
    case $1 in
      -scratch) scratch=${2-}; shift 2 ;;
      *) die "umount: unknown argument $1" ;;
    esac
  done
  need_dir -scratch "$scratch"
  scratch=$(real "$scratch")
  local image
  image=$(image_of "$scratch")
  [ -f "$image" ] || die "umount: $image does not exist; $scratch was not mounted by this script"
  sudo umount "$scratch"
  rm -f "$image"
  echo "unmounted $scratch"
}

nested() {
  case "$1/" in "$2/"*) return 0 ;; esac
  case "$2/" in "$1/"*) return 0 ;; esac
  return 1
}

cmd_run() {
  local target="" scratch="" cache="" mem=512 pids=64 cpu=50 time=60 fsize=64
  local -a envs=() tools=()
  while [ $# -gt 0 ]; do
    case $1 in
      -target) target=${2-}; shift 2 ;;
      -scratch) scratch=${2-}; shift 2 ;;
      -cache) cache=${2-}; shift 2 ;;
      -toolchain) tools+=("${2-}"); shift 2 ;;
      -mem) mem=${2-}; shift 2 ;;
      -pids) pids=${2-}; shift 2 ;;
      -cpu) cpu=${2-}; shift 2 ;;
      -time) time=${2-}; shift 2 ;;
      -fsize) fsize=${2-}; shift 2 ;;
      -env) envs+=("${2-}"); shift 2 ;;
      --) shift; break ;;
      *) die "run: unknown argument $1" ;;
    esac
  done
  [ $# -gt 0 ] || die "run: no command after --"
  for n in "$mem" "$pids" "$cpu" "$time" "$fsize"; do
    is_uint "$n" && [ "$n" -gt 0 ] || die "run: limits must be positive integers"
  done
  need_dir -target "$target"
  need_dir -scratch "$scratch"
  target=$(real "$target")
  scratch=$(real "$scratch")
  mountpoint -q "$scratch" || die "run: $scratch is not a mount point; run '$prog mount' first (disk limit)"
  nested "$target" "$scratch" && die "run: target and scratch must not be the same or nested"
  local -a binds=(--ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/bin /bin
    --symlink usr/sbin /sbin --ro-bind "$target" /target)
  if [ -d /usr/lib64 ]; then binds+=(--symlink usr/lib64 /lib64); fi
  if [ -n "$cache" ]; then
    need_dir -cache "$cache"
    cache=$(real "$cache")
    nested "$cache" "$scratch" && die "run: cache and scratch must not be the same or nested"
    binds+=(--ro-bind "$cache" /cache)
  fi
  local t
  for t in "${tools[@]}"; do
    need_dir -toolchain "$t"
    t=$(real "$t")
    nested "$t" "$scratch" && die "run: toolchain and scratch must not be the same or nested"
    binds+=(--ro-bind "$t" "$t")
  done
  # Toolchain links and loader configuration only; no other host file.
  for t in /etc/alternatives /etc/ld.so.cache /etc/ld.so.conf /etc/ld.so.conf.d; do
    if [ -e "$t" ]; then binds+=(--ro-bind "$t" "$t"); fi
  done
  local -a setenv=(--setenv PATH /usr/bin:/bin --setenv HOME /scratch/home --setenv TMPDIR /scratch/tmp)
  local e name
  for e in "${envs[@]}"; do
    name=${e%%=*}
    [ "$name" != "$e" ] || die "run: -env needs NAME=VALUE"
    [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "run: bad variable name $name"
    case $name in HOME | TMPDIR) die "run: $name is fixed inside scratch" ;; esac
    setenv+=(--setenv "$name" "${e#*=}")
  done
  mkdir -p "$scratch/home" "$scratch/tmp"
  export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
  local bytes=$((1024 * 1024))
  # RLIMIT_NPROC counts every task of this user on the host, so it allows the
  # user's current tasks plus -pids; the scope's TasksMax is the exact limit.
  local nproc=$(($(ps -L -U "$(id -u)" -o lwp= | wc -l) + pids))
  exec systemd-run --user --scope --quiet --collect --expand-environment=no \
    -p MemoryMax="${mem}M" -p MemorySwapMax=0 -p TasksMax="$pids" -p CPUQuota="${cpu}%" -- \
    prlimit --as=$((mem * bytes)) --fsize=$((fsize * bytes)) --nproc="$nproc" --cpu="$time" -- \
    timeout --kill-after=5 "$time" \
    bwrap --unshare-all --die-with-parent --new-session --clearenv \
    "${binds[@]}" \
    --bind "$scratch" /scratch --bind "$scratch/tmp" /tmp \
    --proc /proc --dev /dev --remount-ro /dev \
    --remount-ro / \
    "${setenv[@]}" --chdir /scratch \
    -- "$@"
}

# ---- selftest -------------------------------------------------------------

st_base="" st_scratch=""
st_cleanup() {
  if [ -n "$st_scratch" ] && mountpoint -q "$st_scratch"; then
    "$self" umount -scratch "$st_scratch" >/dev/null 2>&1 || true
  fi
  if [ -n "$st_base" ]; then rm -rf "$st_base"; fi
}

# sbx LIMIT-ARGS... -- CMD: run in the selftest sandbox, stdout and stderr to
# $st_base/out, exit status returned.
sbx() {
  local -a lim=()
  while [ "$1" != "--" ]; do lim+=("$1"); shift; done
  shift
  set +e
  SELFTEST_CANARY=leaked "$self" run -target "$st_base/target" -scratch "$st_scratch" \
    -cache "$st_base/cache" "${lim[@]}" -- "$@" >"$st_base/out" 2>&1
  local rc=$?
  set -e
  return $rc
}

note() { echo "selftest: $*" >&2; }

cmd_selftest() {
  local dir=""
  while [ $# -gt 0 ]; do
    case $1 in
      -dir) dir=${2-}; shift 2 ;;
      *) die "selftest: unknown argument $1" ;;
    esac
  done
  if [ -n "$dir" ]; then
    need_dir -dir "$dir"
    st_base=$(mktemp -d "$(real "$dir")/linux-bwrap-selftest.XXXXXX")
  else
    st_base=$(mktemp -d)
  fi
  trap st_cleanup EXIT
  mkdir "$st_base/target" "$st_base/cache" "$st_base/scratch"
  echo original >"$st_base/target/file"
  st_scratch=$st_base/scratch
  "$self" mount -scratch "$st_scratch" -size-mb 16 >/dev/null

  local net=false envc=false ro=false writes=false limits=false

  # 1. No external network: only lo exists, and an external connect fails
  # while the same sandbox reaches its own loopback.
  if sbx -- /usr/bin/cat /proc/net/dev &&
    [ "$(awk -F: 'NR>2 {gsub(/ /,"",$1); print $1}' "$st_base/out")" = lo ]; then
    if ! sbx -time 10 -- /usr/bin/bash -c 'exec 3<>/dev/tcp/1.1.1.1/53'; then
      net=true
    else note "external connect succeeded"; fi
  else note "interfaces other than lo: $(cat "$st_base/out")"; fi

  # 2. Environment is exactly the allowlist plus PATH, HOME, TMPDIR, and the
  # PWD that bwrap sets for --chdir.
  if sbx -env ALLOWED=1 -- /usr/bin/env; then
    if [ "$(cut -d= -f1 "$st_base/out" | sort | tr '\n' ' ')" = "ALLOWED HOME PATH PWD TMPDIR " ] &&
      grep -qx 'PWD=/scratch' "$st_base/out" && grep -qx 'ALLOWED=1' "$st_base/out" &&
      grep -qx 'HOME=/scratch/home' "$st_base/out" && grep -qx 'TMPDIR=/scratch/tmp' "$st_base/out"; then
      envc=true
    else note "environment: $(tr '\n' ' ' <"$st_base/out")"; fi
  else note "env failed: $(cat "$st_base/out")"; fi

  # 3 and 4. One sandbox tries each write and prints ok or fail per path; a
  # missing line counts as a write that did not fail.
  # shellcheck disable=SC2016 # expanded inside the sandbox
  local probe='for p in "$@"; do
  if (mkdir -p "${p%/*}" && echo x >"$p") 2>/dev/null; then echo "ok $p"; else echo "fail $p"; fi
done'
  local -a denied=(/target/file /target/new /cache/new /usr/new /usr/bin/new
    /probe /etc/probe /dev/probe /dev/shm/probe /proc/probe /home/probe /run/probe)
  if sbx -- /usr/bin/bash -c "$probe" probe /scratch/probe /tmp/probe "${denied[@]}"; then
    local okro=true okw=true p
    for p in /target/file /target/new /cache/new /usr/new /usr/bin/new; do
      grep -qx "fail $p" "$st_base/out" || { okro=false; note "write to $p did not fail"; }
    done
    [ "$(cat "$st_base/target/file")" = original ] || { okro=false; note "target file changed"; }
    [ -z "$(ls -A "$st_base/cache")" ] || { okro=false; note "cache changed"; }
    for p in /probe /etc/probe /dev/probe /dev/shm/probe /proc/probe /home/probe /run/probe; do
      grep -qx "fail $p" "$st_base/out" || { okw=false; note "write to $p did not fail"; }
    done
    if ! grep -qx "ok /scratch/probe" "$st_base/out" || ! grep -qx "ok /tmp/probe" "$st_base/out" ||
      [ ! -f "$st_scratch/probe" ] || [ ! -f "$st_scratch/tmp/probe" ]; then
      okw=false okro=false
      note "scratch write failed: $(tr '\n' ' ' <"$st_base/out")"
    fi
    $okro && ro=true
    $okw && writes=true
  else note "write probe failed: $(cat "$st_base/out")"; fi

  # 5. Each limit trips, and the same command passes below it.
  local okl=true
  sbx -mem 64 -- /usr/bin/python3 -I -c 'b=bytearray(1<<20)' || { okl=false; note "memory control run failed: $(cat "$st_base/out")"; }
  if sbx -mem 64 -- /usr/bin/python3 -I -c 'b=bytearray(200<<20)'; then okl=false; note "memory limit did not trip"; fi
  local fork='import os,sys
n=0
try:
    for i in range(40):
        if os.fork()==0:
            import time; time.sleep(2); os._exit(0)
        n+=1
except OSError:
    sys.exit(1)'
  sbx -pids 64 -- /usr/bin/python3 -I -c "$fork" || { okl=false; note "pids control run failed: $(cat "$st_base/out")"; }
  if sbx -pids 8 -- /usr/bin/python3 -I -c "$fork"; then okl=false; note "pids limit did not trip"; fi
  sbx -fsize 1 -- /usr/bin/bash -c 'head -c 512K /dev/zero > /scratch/small' || { okl=false; note "fsize control run failed"; }
  if sbx -fsize 1 -- /usr/bin/bash -c 'head -c 2M /dev/zero > /scratch/big'; then okl=false; note "fsize limit did not trip"; fi
  [ ! -f "$st_scratch/big" ] || [ "$(stat -c %s "$st_scratch/big")" -le 1048576 ] || { okl=false; note "fsize exceeded"; }
  rm -f "$st_scratch/big" "$st_scratch/small"
  if sbx -fsize 64 -- /usr/bin/bash -c 'head -c 32M /dev/zero > /scratch/fill'; then okl=false; note "disk limit did not trip"; fi
  rm -f "$st_scratch/fill"
  local start=$SECONDS
  if sbx -time 2 -- /usr/bin/sleep 30; then okl=false; note "time limit did not trip"; fi
  [ $((SECONDS - start)) -lt 15 ] || { okl=false; note "time limit took $((SECONDS - start)) s"; }
  if sbx -mem 128 -cpu 50 -time 3 -fsize 2 -pids 16 -- /usr/bin/cat /proc/self/limits; then
    if ! { grep -Eq '^Max cpu time +3 +3 ' "$st_base/out" &&
      grep -Eq '^Max file size +2097152 +2097152 ' "$st_base/out" &&
      grep -Eq '^Max address space +134217728 +134217728 ' "$st_base/out"; }; then
      okl=false
      note "rlimits: $(cat "$st_base/out")"
    fi
  else okl=false; note "limits read failed"; fi
  $okl && limits=true

  printf '{"no_external_network":%s,"empty_allowlisted_environment":%s,"read_only_target_and_toolchain":%s,"scratch_only_writes":%s,"resource_limits":%s}\n' \
    "$net" "$envc" "$ro" "$writes" "$limits"
  [ "$net$envc$ro$writes$limits" = truetruetruetruetrue ]
}

self=$(cd "$(dirname "$0")" && pwd -P)/${0##*/}
[ "$(uname -s)" = Linux ] || die "Linux only; on macOS run audits that need execution on a Linux host"
[ $# -gt 0 ] || die "usage: $prog mount|umount|run|selftest ..."
sub=$1
shift
case $sub in
  mount) cmd_mount "$@" ;;
  umount) cmd_umount "$@" ;;
  run) cmd_run "$@" ;;
  selftest) cmd_selftest "$@" ;;
  *) die "unknown command $sub" ;;
esac
