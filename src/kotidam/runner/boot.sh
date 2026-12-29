#!/bin/sh
# Builds the scanner's whole world and then becomes the scanner.
#
# Runs as the first process of new user, mount, network, process, IPC and host-name namespaces
# (started by `unshare`). Everything the scanner can see is assembled here:
#   /work  the private copy of the project, read-only
#   /out   one empty folder for results
#   /usr   the operating system's programs, read-only
#   plus the scanner's own files, read-only, as listed by the caller.
# There is no home folder, no network device except a dead loopback, and after
# the last line no privileges.
#
# usage: boot.sh ROOT SNAPSHOT OUT [SOURCE=TARGET | +SOURCE=TARGET]... -- COMMAND...
#   SOURCE=TARGET   show SOURCE read-only at TARGET
#   +SOURCE=TARGET  show SOURCE writable at TARGET (a tool's own data folder only; the
#                   caller checks afterwards that its contents are unchanged)
#
# Anything here that cannot be done stops the run. Nothing is skipped quietly.
set -eu
NPROC=1024   # processes and threads the scanner may have at once

fail() { echo "sandbox: $1" >&2; exit 96; }

# Make one mount read-only. A mount inherited from the computer keeps some of its flags
# locked, and a request that leaves one out is refused, so the usual combinations are tried.
read_only() {
  for flags in ro,nosuid,nodev ro,nosuid ro,nosuid,nodev,noexec ro,nosuid,noexec ro; do
    if mount -o "remount,bind,$flags" "$1" 2>/dev/null; then return 0; fi
  done
  return 1
}
ROOT=$1; SNAP=$2; OUT=$3; shift 3

# Its own name for the machine, so the computer's real name is not shown.
hostname sandbox 2>/dev/null || true

mount -t tmpfs -o size=512m,mode=755,nosuid,nodev tmpfs "$ROOT"
cd "$ROOT"
mkdir -p usr etc dev proc tmp work out home .old
mount --rbind /usr usr
read_only usr || fail "the system folder could not be made read-only"
# Other file systems mounted somewhere under /usr came along with it. Each is made
# read-only too. (Longest paths last, so that a parent is done before what is inside it.)
awk -v root="$ROOT/usr/" 'index($5, root) == 1 { print $5 }' /proc/self/mountinfo | sort |
while IFS= read -r inner; do
  read_only "$(printf '%b' "$inner")" || fail "a folder under the system folder could not be made read-only"
done
for l in bin sbin lib lib64 lib32; do
  if [ -L "/$l" ]; then ln -s "$(readlink "/$l")" "$l"; fi
done
for f in ld.so.cache ld.so.conf; do
  if [ -e "/etc/$f" ]; then
    : > "etc/$f"; mount --bind "/etc/$f" "etc/$f"
    read_only "etc/$f" || fail "a system file could not be made read-only"
  fi
done
printf 'root:x:0:0:sandbox:/home:/bin/false\n' > etc/passwd
printf 'root:x:0:\n' > etc/group
for d in null zero urandom; do : > "dev/$d"; mount --bind "/dev/$d" "dev/$d"; done
mount -t proc proc proc
mount --bind "$SNAP" work
mount -o remount,bind,ro,nosuid,nodev work
mount --bind "$OUT" out
mount -o remount,bind,nosuid,nodev out

while [ "$1" != "--" ]; do
  spec=$1; shift
  writable=no
  case "$spec" in +*) writable=yes; spec=${spec#+};; esac
  src=${spec%%=*}; dst=${spec#*=}
  if [ -d "$src" ]; then mkdir -p ".$dst"; else mkdir -p ".$(dirname "$dst")"; : > ".$dst"; fi
  mount --bind "$src" ".$dst"
  if [ "$writable" = yes ]; then
    mount -o remount,bind,nosuid,nodev ".$dst" || fail "a scanner's data folder could not be mounted"
  else
    read_only ".$dst" || fail "a scanner file could not be made read-only"
  fi
done
shift

pivot_root . .old
umount -l /.old
rmdir /.old 2>/dev/null || true
cd /work
exec prlimit "--nproc=$NPROC" -- setpriv --no-new-privs --bounding-set=-all --inh-caps=-all -- "$@"
