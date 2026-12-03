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
# Nothing under scratch is resolved on the host: scratch is bound as a whole,
# and /tmp is a symlink to it inside the sandbox.
#
# Usage:
#   linux-bwrap.sh mount -scratch DIR -size-mb N
#   linux-bwrap.sh umount -scratch DIR
#   linux-bwrap.sh run -target DIR -scratch DIR [-cache DIR] [-toolchain DIR]...
#       [-mem MB] [-as MB|unlimited] [-pids N] [-cpu PCT] [-time SEC] [-fsize MB]
#       [-env NAME=VALUE]... [-unit NAME] -- COMMAND [ARG]...
#
# -mem is the scope's MemoryMax for all processes together (default 512).
# -as is each process's RLIMIT_AS (default 4 x -mem); JVM, Go, and Node
# toolchains reserve far more address space than they use. Use -as unlimited
# only on a host whose selftest reports resource_limits true, since MemoryMax
# is then the only memory limit. A JVM fits under the default with
# -env "JAVA_TOOL_OPTIONS=-Xmx256m -XX:CompressedClassSpaceSize=64m
# -XX:ReservedCodeCacheSize=64m". -unit names the systemd scope (diagnostics).
# The scope uses OOMPolicy=continue: the kernel kills the largest process when
# the scope reaches MemoryMax, and the command sees that process fail.
#   linux-bwrap.sh selftest [-dir DIR]
#
# Inside the sandbox the target is /target, the cache /cache, and scratch
# /scratch; HOME, TMPDIR, PWD, and the /tmp symlink all point at /scratch.
# No other variable is set unless -env names it.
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

# A decimal integer with no leading zero, so bash never reads it as octal.
is_uint() { case $1 in '' | *[!0-9]* | 0?*) return 1 ;; esac; }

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

# The image file behind the loop device mounted exactly at DIR, or nothing.
backing_file() {
  local dev
  dev=$(findmnt -n -o SOURCE --mountpoint "$1" 2>/dev/null) || return 0
  case $dev in /dev/loop[0-9]*) cat "/sys/block/${dev#/dev/}/loop/backing_file" 2>/dev/null ;; esac
}

# The user's home directory from the password database; the parent may
# launch this script from an empty environment.
home_dir() {
  local entry home
  entry=$(getent passwd "$(id -u)") || die "no password entry for uid $(id -u)"
  home=$(printf '%s\n' "$entry" | cut -d: -f6)
  { [ -n "$home" ] && [ -d "$home" ]; } || die "home directory of uid $(id -u) not found"
  real "$home"
}

# A read-only source may not expose the whole host, the user's home, runtime
# sockets, host configuration or temporary files, or kernel interfaces, and
# may not contain scratch. /etc/java-* is allowed; run binds it anyway.
ro_source_ok() {
  local what=$1 dir=$2 scratch=$3 home
  home=$(home_dir)
  case $dir in
    /etc/java-*) ;;
    / | /run | /run/* | /proc | /proc/* | /sys | /sys/* | /dev | /dev/* | /tmp | /tmp/* | /var | /var/* | /etc | /etc/*)
      die "run: $what $dir exposes host state" ;;
  esac
  case "$home/" in "$dir/"*) die "run: $what $dir contains the home directory" ;; esac
  nested "$dir" "$scratch" && die "run: $what $dir and scratch must not be the same or nested"
  return 0
}

# version_at_least ACTUAL MINIMUM: dotted numeric comparison.
version_at_least() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" = "$2" ]
}

# --disable-userns needs bubblewrap 0.8.0; OOMPolicy on a scope needs
# systemd 253. Older hosts fail closed.
versions_ok() {
  local b s
  b=$(bwrap --version 2>/dev/null | awk '{print $2}')
  s=$(systemd-run --version 2>/dev/null | awk 'NR==1 {print $2}')
  { [ -n "$b" ] && version_at_least "$b" 0.8.0; } || die "bubblewrap 0.8.0 or later is required (found ${b:-none})"
  { [ -n "$s" ] && is_uint "$s" && [ "$s" -ge 253 ]; } || die "systemd 253 or later is required (found ${s:-none})"
}

controllers_ok() {
  local uid f c
  uid=$(id -u)
  f=/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/cgroup.controllers
  [ -r "$f" ] || die "run: $f is missing; the systemd user manager must delegate cgroups"
  for c in memory pids cpu; do
    grep -qw "$c" "$f" || die "run: the user manager does not delegate the $c controller"
  done
}

cmd_run() {
  local target="" scratch="" cache="" mem=512 as="" pids=64 cpu=50 time=60 fsize=64 unit=""
  local -a envs=() tools=()
  while [ $# -gt 0 ]; do
    case $1 in
      -target) target=${2-}; shift 2 ;;
      -scratch) scratch=${2-}; shift 2 ;;
      -cache) cache=${2-}; shift 2 ;;
      -toolchain) tools+=("${2-}"); shift 2 ;;
      -mem) mem=${2-}; shift 2 ;;
      -as) as=${2-}; shift 2 ;;
      -pids) pids=${2-}; shift 2 ;;
      -cpu) cpu=${2-}; shift 2 ;;
      -time) time=${2-}; shift 2 ;;
      -fsize) fsize=${2-}; shift 2 ;;
      -env) envs+=("${2-}"); shift 2 ;;
      -unit) unit=${2-}; shift 2 ;;
      --) shift; break ;;
      *) die "run: unknown argument $1" ;;
    esac
  done
  [ $# -gt 0 ] || die "run: no command after --"
  local n
  for n in "$mem" "$pids" "$cpu" "$time" "$fsize"; do
    is_uint "$n" && [ "$n" -gt 0 ] || die "run: limits must be positive decimal integers without a leading zero"
  done
  local bytes=$((1024 * 1024)) aslimit
  case $as in
    "") aslimit=$((4 * mem * bytes)) ;;
    unlimited) aslimit=unlimited ;;
    *) { is_uint "$as" && [ "$as" -gt 0 ]; } || die "run: -as must be a positive decimal integer or unlimited"
      aslimit=$((as * bytes)) ;;
  esac
  if [ -n "$unit" ]; then
    [[ $unit =~ ^[A-Za-z0-9_-]{1,64}$ ]] || die "run: bad unit name $unit"
  fi
  need_dir -target "$target"
  need_dir -scratch "$scratch"
  target=$(real "$target")
  scratch=$(real "$scratch")
  [ "$(backing_file "$scratch")" = "$(image_of "$scratch")" ] ||
    die "run: $scratch is not mounted from $(image_of "$scratch"); run '$prog mount' first (disk limit)"
  ro_source_ok -target "$target" "$scratch"
  local -a binds=(--ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/bin /bin
    --symlink usr/sbin /sbin --ro-bind "$target" /target)
  if [ -d /usr/lib64 ]; then binds+=(--symlink usr/lib64 /lib64); fi
  if [ -n "$cache" ]; then
    need_dir -cache "$cache"
    cache=$(real "$cache")
    ro_source_ok -cache "$cache" "$scratch"
    binds+=(--ro-bind "$cache" /cache)
  fi
  local t
  for t in "${tools[@]}"; do
    need_dir -toolchain "$t"
    t=$(real "$t")
    ro_source_ok -toolchain "$t" "$scratch"
    case $t in /scratch | /scratch/* | /target | /target/* | /cache | /cache/* | /tmp | /tmp/*)
      die "run: -toolchain $t collides with a sandbox path" ;;
    esac
    binds+=(--ro-bind "$t" "$t")
  done
  # Toolchain links, loader configuration, and Java configuration only; no
  # other host file.
  for t in /etc/alternatives /etc/ld.so.cache /etc/ld.so.conf /etc/ld.so.conf.d /etc/java-*; do
    if [ -e "$t" ]; then binds+=(--ro-bind "$t" "$t"); fi
  done
  local -a setenv=(--setenv PATH /usr/bin:/bin --setenv HOME /scratch --setenv TMPDIR /scratch)
  local e name
  for e in "${envs[@]}"; do
    name=${e%%=*}
    [ "$name" != "$e" ] || die "run: -env needs NAME=VALUE"
    [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "run: bad variable name $name"
    case $name in HOME | TMPDIR | PWD) die "run: $name is fixed inside scratch" ;; esac
    setenv+=(--setenv "$name" "${e#*=}")
  done
  versions_ok
  controllers_ok
  local -a scope=(--user --scope --quiet --collect --expand-environment=no)
  if [ -n "$unit" ]; then scope+=(--unit "$unit"); fi
  # RLIMIT_NPROC counts every task of this user on the host, so it allows the
  # user's current tasks plus -pids; the scope's TasksMax is the exact limit.
  local nproc=$(($(ps -L -U "$(id -u)" -o lwp= | wc -l) + pids))
  # env -i: bwrap's own process is visible inside as PID 1, so it starts with
  # an empty environment too.
  exec systemd-run "${scope[@]}" \
    -p MemoryMax="${mem}M" -p MemorySwapMax=0 -p OOMPolicy=continue -p TasksMax="$pids" -p CPUQuota="${cpu}%" -- \
    prlimit --as="$aslimit" --fsize=$((fsize * bytes)) --nproc="$nproc" --cpu="$time" -- \
    timeout --kill-after=5 "$time" \
    env -i \
    bwrap --unshare-all --unshare-user --disable-userns --die-with-parent --new-session --clearenv \
    "${binds[@]}" \
    --bind "$scratch" /scratch --symlink scratch /tmp \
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
out() { tr '\n' ' ' <"$st_base/out"; }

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
  mkdir "$st_base/target" "$st_base/cache" "$st_base/scratch" "$st_base/victim"
  echo original >"$st_base/target/file"
  st_scratch=$st_base/scratch
  local none='{"no_external_network":false,"empty_allowlisted_environment":false,"read_only_target_and_toolchain":false,"scratch_only_writes":false,"resource_limits":false}'
  if ! (versions_ok) || ! "$self" mount -scratch "$st_scratch" -size-mb 16 >/dev/null; then
    note "host setup failed; no control can be proven"
    echo "$none"
    return 1
  fi

  local net=false envc=false ro=false writes=false limits=false

  # 1. No external network: only lo exists, an external connect fails, and
  # the same sandbox reaches its own loopback.
  local loop='import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(1)
c=socket.create_connection(s.getsockname(), timeout=5); a,_=s.accept()
c.sendall(b"ping"); assert a.recv(4)==b"ping"; print("loopback ok")'
  if ! { sbx -- /usr/bin/cat /proc/net/dev &&
    [ "$(awk -F: 'NR>2 {gsub(/ /,"",$1); print $1}' "$st_base/out")" = lo ]; }; then
    note "interfaces other than lo: $(out)"
  elif sbx -time 10 -- /usr/bin/bash -c 'exec 3<>/dev/tcp/1.1.1.1/53'; then
    note "external connect succeeded"
  elif ! sbx -- /usr/bin/python3 -I -c "$loop" || ! grep -qx 'loopback ok' "$st_base/out"; then
    note "loopback failed: $(out)"
  else
    net=true
  fi

  # 2. The environment is exactly the allowlist plus PATH, HOME, TMPDIR, and
  # the PWD that bwrap sets for --chdir; no process in the sandbox, PID 1
  # included, carries a host variable.
  local okenv=true
  if sbx -env ALLOWED=1 -- /usr/bin/env; then
    if ! [ "$(cut -d= -f1 "$st_base/out" | sort | tr '\n' ' ')" = "ALLOWED HOME PATH PWD TMPDIR " ] ||
      ! grep -qx 'PWD=/scratch' "$st_base/out" || ! grep -qx 'ALLOWED=1' "$st_base/out" ||
      ! grep -qx 'HOME=/scratch' "$st_base/out" || ! grep -qx 'TMPDIR=/scratch' "$st_base/out"; then
      okenv=false
      note "environment: $(out)"
    fi
  else okenv=false; note "env failed: $(out)"; fi
  # shellcheck disable=SC2016 # expanded inside the sandbox
  if sbx -- /usr/bin/bash -c 'n=0; for f in /proc/[0-9]*/environ; do tr "\0" "\n" <"$f" && n=$((n+1)); done; echo "read $n"'; then
    if grep -q 'SELFTEST_CANARY\|XDG_RUNTIME_DIR\|DBUS_SESSION' "$st_base/out" || ! grep -q '^read [1-9]' "$st_base/out"; then
      okenv=false
      note "process environments: $(out)"
    fi
  else okenv=false; note "environ read failed: $(out)"; fi
  # No nested user namespace, which could map a new identity.
  if sbx -- /usr/bin/unshare -U /usr/bin/true; then okenv=false; note "nested user namespace allowed"; fi
  $okenv && envc=true

  # 3 and 4. One sandbox tries each write and prints ok or fail per path; a
  # missing line counts as a write that did not fail.
  # shellcheck disable=SC2016 # expanded inside the sandbox
  local probe='for p in "$@"; do
  d=${p%/*}
  if ( { [ -z "$d" ] || mkdir -p "$d"; } && echo x >"$p") 2>/dev/null; then echo "ok $p"; else echo "fail $p"; fi
done'
  local -a rodenied=(/target/file /target/new /cache/new /usr/new /usr/bin/new)
  local -a wdenied=(/probe /etc/probe /dev/probe /dev/shm/probe /proc/probe /home/probe /run/probe /newdir/probe)
  if sbx -- /usr/bin/bash -c "$probe" probe /scratch/probe1 /tmp/probe2 "${rodenied[@]}" "${wdenied[@]}"; then
    local okro=true okw=true p
    for p in "${rodenied[@]}"; do
      grep -qx "fail $p" "$st_base/out" || { okro=false; note "write to $p did not fail"; }
    done
    [ "$(cat "$st_base/target/file")" = original ] || { okro=false; note "target file changed"; }
    [ -z "$(ls -A "$st_base/cache")" ] || { okro=false; note "cache changed"; }
    for p in "${wdenied[@]}"; do
      grep -qx "fail $p" "$st_base/out" || { okw=false; note "write to $p did not fail"; }
    done
    if ! grep -qx "ok /scratch/probe1" "$st_base/out" || ! grep -qx "ok /tmp/probe2" "$st_base/out" ||
      [ ! -f "$st_scratch/probe1" ] || [ ! -f "$st_scratch/probe2" ]; then
      okw=false okro=false
      note "scratch write failed: $(out)"
    fi
  else okro=false okw=false; note "write probe failed: $(out)"; fi
  # A symlink planted in scratch by one run must not let the next run write
  # to the host directory it names.
  local victim=$st_base/victim
  if sbx -- /usr/bin/bash -c "mkdir -p /scratch/tmp /scratch/home && mv /scratch/tmp /scratch/t0 && mv /scratch/home /scratch/h0 &&
      ln -s $victim /scratch/tmp && ln -s $victim /scratch/home && ln -s $victim /scratch/link"; then
    # shellcheck disable=SC2016 # expanded inside the sandbox
    sbx -- /usr/bin/bash -c 'for p in /tmp/escaped /scratch/tmp/escaped /scratch/home/escaped /scratch/link/escaped "$HOME/tmp/escaped"; do echo x >"$p"; done' || true
    sbx -- /usr/bin/true || { okw=false; note "run after planted symlinks failed: $(out)"; }
    [ -z "$(ls -A "$victim")" ] || { okw=false; note "write escaped scratch into $victim"; }
  else okw=false; note "could not plant symlinks: $(out)"; fi
  rm -rf "${st_scratch:?}/"*
  $okro && ro=true
  $okw && writes=true

  # 5. Each limit trips, and the same command passes below it.
  local okl=true
  # Address space per process.
  sbx -mem 64 -as 64 -- /usr/bin/python3 -I -c 'b=bytearray(1<<20)' || { okl=false; note "address-space control run failed: $(out)"; }
  if sbx -mem 64 -as 64 -- /usr/bin/python3 -I -c 'b=bytearray(200<<20)'; then okl=false; note "address-space limit did not trip"; fi
  # MemoryMax across processes: each child stays under its address-space
  # limit, but together they exceed the scope, so the kernel OOM-kills one.
  local hog='import os,sys,time
mb=int(sys.argv[1]); kids=[]
for i in range(4):
    pid=os.fork()
    if pid==0:
        b=bytearray(mb<<20)
        for j in range(0,len(b),4096): b[j]=1
        time.sleep(2); os._exit(0)
    kids.append(pid)
killed=0
for pid in kids:
    _,st=os.waitpid(pid,0)
    if os.WIFSIGNALED(st) and os.WTERMSIG(st)==9: killed+=1
sys.exit(3 if killed else 0)'
  sbx -mem 128 -as 512 -- /usr/bin/python3 -I -c "$hog" 8 || { okl=false; note "memory control run failed: $(out)"; }
  local rc=0
  sbx -mem 128 -as 512 -- /usr/bin/python3 -I -c "$hog" 60 || rc=$?
  case $rc in 3 | 137) ;; *) okl=false; note "MemoryMax did not OOM-kill (exit $rc): $(out)" ;; esac
  local fork='import os,sys
try:
    for i in range(40):
        if os.fork()==0:
            import time; time.sleep(2); os._exit(0)
except OSError:
    sys.exit(1)'
  sbx -pids 64 -- /usr/bin/python3 -I -c "$fork" || { okl=false; note "pids control run failed: $(out)"; }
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
      grep -Eq '^Max address space +536870912 +536870912 ' "$st_base/out"; }; then
      okl=false
      note "rlimits: $(out)"
    fi
  else okl=false; note "limits read failed"; fi
  # The scope's cgroup carries the CPU quota, memory, swap, and task limits.
  local unit=linux-bwrap-selftest-$$ cg="" _
  sbx -mem 96 -cpu 30 -pids 12 -time 20 -unit "$unit" -- /usr/bin/sleep 10 &
  local bg=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    cg=$(systemctl --user show -p ControlGroup --value "$unit.scope" 2>/dev/null || true)
    [ -z "$cg" ] || break
    sleep 0.5
  done
  if [ -n "$cg" ] && [ "$(cat "/sys/fs/cgroup$cg/cpu.max")" = "30000 100000" ] &&
    [ "$(cat "/sys/fs/cgroup$cg/memory.max")" = $((96 * 1024 * 1024)) ] &&
    [ "$(cat "/sys/fs/cgroup$cg/memory.swap.max")" = 0 ] &&
    [ "$(cat "/sys/fs/cgroup$cg/pids.max")" = 12 ]; then :
  else
    okl=false
    note "scope cgroup limits not found or wrong at /sys/fs/cgroup$cg"
  fi
  systemctl --user kill "$unit.scope" >/dev/null 2>&1 || true
  wait "$bg" || true
  $okl && limits=true

  printf '{"no_external_network":%s,"empty_allowlisted_environment":%s,"read_only_target_and_toolchain":%s,"scratch_only_writes":%s,"resource_limits":%s}\n' \
    "$net" "$envc" "$ro" "$writes" "$limits"
  [ "$net$envc$ro$writes$limits" = truetruetruetruetrue ]
}

self=$(cd "$(dirname "$0")" && pwd -P)/${0##*/}
# systemd-run --user and systemctl --user find the user manager through it.
export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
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
