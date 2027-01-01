#!/bin/sh
# Builds a static Linux `taka` for the machine's own architecture. Run as root in `debian:trixie`.
# usage, at the root of the repository: scripts/build-static.sh <output>
#
# Blood documents static executables for musl only, which its TLS package has no archive for. This links
# with glibc instead: keep the two checks at the end, a new version of Blood could change that.
set -eu
apt-get update -qq
apt-get install -y -qq --no-install-recommends curl ca-certificates git clang lld libc6-dev binutils
scripts/install-blood.sh
export PATH="$HOME/.blood/bin:$PATH"
# Blood picks its flags by the name of the compiler, so it must be `clang`.
mkdir -p /tmp/static-cc
printf '#!/bin/sh\nexec /usr/bin/clang -static "$@"\n' > /tmp/static-cc/clang
chmod +x /tmp/static-cc/clang
blood pkg fetch
# Without BLOOD_CPU the binary needs a recent processor: it stops at once on a Raspberry Pi 4.
BLOOD_CPU=generic BLOOD_CC=/tmp/static-cc/clang blood build --release --frozen -o "$1"
headers=$(readelf -lW "$1")
dynamic=$(readelf -dW "$1")
case "$headers$dynamic" in
  *INTERP* | *NEEDED*) echo "$1 is not static" >&2; exit 1 ;;
esac
