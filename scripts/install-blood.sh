#!/bin/sh
# Installs the version of Blood that package.blood names, in ~/.blood. The installer is pinned by commit.
set -eu
version=$(sed -n 's/^ *toolchain: "\(.*\)"$/\1/p' "$(dirname "$0")/../package.blood")
installer=$(mktemp)
curl -fsSL --proto '=https' -o "$installer" \
  https://raw.githubusercontent.com/anomalyco/blood/c28f09053cb2fdabfd3bd6ee6aa8222ad3614309/tools/install/install.sh
sh "$installer" --version "$version"
rm "$installer"
