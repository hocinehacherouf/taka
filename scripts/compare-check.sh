#!/usr/bin/env bash
# Compares `taka check` with the Rust version, on recorded answers: same report, same exit code.
# Usage: compare-check.sh <taka.recorded.main of Blood> <debug build of the Rust taka>
set -euo pipefail
blood=$(realpath "$1") rust=$(realpath "$2")
fixtures=$(cd "$(dirname "$0")/../crates/taka-core/tests/fixtures/http" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TAKA_TEST_NOW=2026-12-31T00:00:00Z
count=0

# compare <fixture dir> <project dir> <arguments...>, eight at a time
compare() {
  count=$((count + 1))
  compare_one "$count" "$@" >"$work/result-$count" 2>&1 &
  if ((count % 8 == 0)); then wait; fi
}

compare_one() {
  local at="$work/case-$1" dir=$2 project=$3; shift 3
  for one in blood rust; do
    local code=0
    (cd "$project" && HOME="$at-$one" TAKA_TEST_FIXTURES="$fixtures/$dir" "${!one}" "$@") \
      >"$at.$one.out" 2>"$at.$one.err" || code=$?
    echo "exit $code" >>"$at.$one.err"
    # Key order and the spelling of a number are no difference.
    if [[ " $* " == *" json "* && -s "$at.$one.out" ]]; then
      python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin, parse_int=float), sort_keys=True, indent=1))' \
        <"$at.$one.out" >"$at.json" && mv "$at.json" "$at.$one.out"
    fi
    # What each JSON library says of a broken text, up to the end of the line, is its own.
    sed -i.bak 's/invalid JSON: .*/invalid JSON/' "$at.$one.out" "$at.$one.err"
  done
  if diff -u "$at.rust.out" "$at.blood.out" && diff -u "$at.rust.err" "$at.blood.err"; then
    echo identical
  else
    echo "DIFFERENT: $dir $(basename "$project"): $*"
  fi
}

mkdir -p "$work/none" "$work/config/.cargo" "$work/legacy/.cargo" "$work/patch" "$work/deps" "$work/broken" \
  "$work/linked/real" "$work/include/.cargo" "$work/strict"
printf '[source.crates-io]\nreplace-with = "m"\n' >"$work/config/.cargo/config.toml"
printf '[source.crates-io]\nreplace-with = "m"\n' >"$work/legacy/.cargo/config"
printf 'include = "other.toml"\n' >"$work/include/.cargo/config.toml"
printf '[patch.crates-io]\nsmall = { package = "smallvec", git = "https://example.com/s" }\n[replace]\n"time:0.1.43" = { git = "https://example.com/t" }\n' >"$work/patch/Cargo.toml"
printf '[dependencies]\nsmallvec = { version = "1", registry = "acme" }\nserde = "1"\n[target."cfg(unix)".dev-dependencies]\ntime = { path = "../time" }\n[workspace.dependencies]\nbytes = { version = "1", registry = "crates-io" }\n' >"$work/deps/Cargo.toml"
printf '[dependencies\n' >"$work/broken/Cargo.toml"
printf '[net]\n' >"$work/linked/real/config.toml"; ln -s real "$work/linked/.cargo"
printf 'extends: [strict]\n' >"$work/strict/.taka.yaml"

for format in json terminal; do
  # 1.6.1, 0.2.23 and 1.11.1 are the first versions with the fix.
  for crate in smallvec@1.6.0 smallvec@1.6.1 smallvec@1.15.2 smallvec@9.9.9 time@0.1.43 time@0.2.23 \
    bytes@1.10.1 bytes@1.11.1 smallvec@1.6.1-rc.1 smallvec@1.6.0+build serde@1.0.219 tokio@1.40.0 nothere@1.0.0; do
    compare cargo "$work/none" --format "$format" check cargo "$crate"
    compare cargo "$work/strict" --format "$format" check cargo "$crate"
  done
done
for project in config legacy include patch deps broken linked; do
  for crate in smallvec@1.6.0 time@0.1.43 bytes@1.10.1; do
    compare cargo "$work/$project" --format json check cargo "$crate"
  done
done
compare cargo "$work/none" --offline check cargo smallvec@1.6.0
compare cargo "$work/none" check cargo smallvec
compare cargo "$work/none" check cargo 'sm/all@1.0.0'

# --- pypi ---
# put <project> <file> <printf format>: writes a settings file of a project.
put() { mkdir -p "$(dirname "$work/$1/$2")"; printf -- "$3" >"$work/$1/$2"; }
mkdir -p "$work/py-none" "$work/py-strict"
printf 'extends: [strict]\n' >"$work/py-strict/.taka.yaml"
for format in json terminal; do
  for one in requests==2.31.0 Requests@2.32.0 requests==2.32 requests==2.32.3 requests==9.9 requests==2.32.0+cpu \
    zope.interface==1.0 Zope_Interface==1 zope-interface==1.5 zope--interface==2.0 zope-interface==2.0+cpu \
    zope-interface==2.1 zope-interface==2.2 zope-interface==2.3 zope-interface==3.0.0rc1 zope-interface==v4.0.0-1 \
    zope-interface==4.0.0.post1 evil==1.0 empty==1.0 down==1.0 denied==1.0 slow==1.0 gone==1.0 nofiles==1.0 \
    nullfiles==1.0 nullhashes==1.0 baddate==1.0 html==1.0 paged==1.0 noosv==1.0 nothere==1.0; do
    compare pypi-check "$work/py-none" --format "$format" check pypi "$one"
    compare pypi-check "$work/py-strict" --format "$format" check pypi "$one"
  done
done
compare pypi-check "$work/py-none" --offline check pypi requests==2.32.0
for bad in requests 'requests>=2' requests== a/b==1.0 -x==1.0 'requests==one'; do
  compare pypi-check "$work/py-none" check pypi "$bad"
done

i=0
# routes <file> <content> [<file> <content>]...: one project, checked for requests.
routes() {
  i=$((i + 1))
  local project="py-$i"
  mkdir -p "$work/$project"
  while (($#)); do put "$project" "$1" "$2"; shift 2; done
  compare pypi-check "$work/$project" --format json check pypi requests==2.32.0
}
index='--index-url https://example.com/simple\n'
for option in '--index-url x' '--extra-index-url=x' '--find-links ./w' '-ix' '--no-index -f ./w' '--pypi-url=x' \
  '"--index-url" x' '--pre \\\n -i x' '# note \\\n-i x' 'a \\\n# note \\\n-i x' '# -i x' 'a==1 # -i x' "'-i x'"; do
  routes requirements.txt "a==1\n$option\n"
done
routes requirements.txt '\xef\xbb\xbf-i x\n'
routes requirements.txt '-r base.txt\n'
routes requirements.txt '-r requirements-base.txt\n' requirements-base.txt "$index"
routes requirements.txt '-r requirements-base.txt\n' requirements-base.txt 'a==1\n'
routes requirements.txt '--requirement=requirements-base.txt\n' requirements-base.txt "$index"
routes requirements.txt '-rrequirements-base.txt\n' requirements-base.txt 'a==1\n'
routes requirements.txt '-c constraints.txt\n' constraints.txt "$index"
routes requirements.txt '--constraint constraints.txt\n' constraints.txt 'requests @ https://example.com/r\n'
routes requirements.txt '-r constraints.txt\n' constraints.txt 'requests @ https://example.com/r\n'
routes requirements.txt '-r requirements/base.txt\n' requirements/base.txt 'requests @ https://example.com/r\n'
routes requirements.txt '-r requirements/constraints.txt\n' requirements/constraints.txt 'requests @ https://example.com/r\n'
routes requirements.txt '-r "requirements two.txt"\n' 'requirements two.txt' "$index"
routes requirements.txt '-r "requirements two.txt"\n' 'requirements two.txt' 'a==1\n'
routes requirements.txt '-r requirements-a.txt\n' requirements-a.txt '-r requirements.txt\n'
routes requirements.txt '-r requirements-a.txt\n' requirements-a.txt '-r requirements-b.txt\n' requirements-b.txt "-r requirements-a.txt\n$index"
routes requirements.txt '-r ../requirements-out.txt\n'
routes requirements.txt '-r /etc/requirements.txt\n'
routes requirements.txt '-r ~/requirements.txt\n'
routes requirements.txt '-r https://example.com/requirements.txt\n'
routes requirements.txt '-r uv.lock\n' uv.lock 'version = 1\n[[package]]\nname = "requests"\nversion = "2.32.0"\nsource = { registry = "https://example.com" }\n'
routes requirements.txt '-r\n'
routes requirements.txt 'requests @ https://u:p@example.com/r.tar.gz\n'
routes requirements.txt 'Requests[socks] @ git+https://example.com/r ; os_name == "posix"\n'
routes requirements.txt 'git+https://t@example.com/o/repo.git@v1#egg=requests\n'
routes requirements.txt '-e git+git@example.com:org/requests\n'
routes requirements.txt '--editable=https://example.com/x/requests/?a=1\n'
routes requirements.txt 'https://example.com/requests\n'
routes requirements.txt 'file:///tmp/requests\n'
routes requirements.txt './requests\n-e .\nvendor/requests.whl\nrequests-1.0.tar.gz\n'
routes requirements.txt 'requests==2.32.0 --hash=sha256:aa\nrequests>=2\n'
routes requirements.txt 'acme @ git+https://example.com/a\n'
routes requirements.txt 'a==1\n'
routes requirements-dev.txt "$index"
for file in uv.toml pip.conf pip.ini; do
  routes "$file" '[global]\nindex_url : x\n'
  routes "$file" '[global]\ntimeout = 1\n'
  routes "$file" ''
done
routes pip.conf '[global]\n  --Extra-Index-URL=x\n'
routes pip.ini '[install]\r\nfind-links =\r\n  ./w\r\n'
for toml in 'index-url = "x"' 'extra-index-url = ["x"]' 'find-links = ["x"]' '[[index]]\nurl = "x"' \
  '[pip]\nindex-url = "x"' '[pip]\npython = "3"' 'sources = 1' 'pip = 1' 'not toml' 'a = 1\na = 2' '[sources]\nrequests = { path = "r" }'; do
  routes uv.toml "$toml\n"
done
for toml in '[tool.uv]\nindex-url = "x"' '[[tool.uv.index]]\nurl = "x"' '[tool.uv.pip]\nextra-index-url = ["x"]' \
  '[tool.uv.sources]\nRequests = { git = "x" }' '[tool.uv.sources]\nrequests = { workspace = true }' \
  '[tool.uv.sources]\nother = { git = "x" }' '[tool.uv]\nsources = []' '[tool]\nuv = 1' 'tool = 1' \
  '[project]\nname = 1' '[project]\ndependencies = "x"' '[project]\ndependencies = [1, "a"]' \
  '[project]\noptional-dependencies = { x = 1 }' '[dependency-groups]\ndev = [{ include-group = "x" }]' \
  '[project]\ndependencies = ["requests @ https://example.com/r"]' \
  '[project]\nname = "requests"\ndependencies = ["requests @ https://example.com/r"]' \
  '[project.optional-dependencies]\nx = ["Requests[a]@ git+https://example.com/r"]' \
  '[dependency-groups]\ndev = ["git+https://example.com/requests"]' \
  '[project]\ndependencies = ["requests>=2"]' 'not toml'; do
  routes pyproject.toml "$toml\n"
done
# What is beside and above an included file holds for it.
deep='-r api/deep/requirements.txt\n'
routes requirements.txt "$deep" api/deep/requirements.txt 'requests==2.32.0\n' api/pyproject.toml '[[tool.uv.index]]\nurl = "x"\n'
routes requirements.txt "$deep" api/deep/requirements.txt 'a==1\n' api/pyproject.toml '[[tool.uv.index]]\nurl = "x"\n'
routes requirements.txt "$deep" api/deep/requirements.txt 'requests==2.32.0\n' api/pip.conf 'index-url=x\n'
routes requirements.txt "$deep" api/deep/requirements.txt 'requests==2.32.0\n' api/deep/uv.toml 'not toml'
routes requirements.txt "$deep" api/deep/requirements.txt 'a==1\n' api/requirements.txt "requests\n$index"
routes requirements.txt "$deep" api/deep/requirements.txt 'a==1\n' api/requirements.txt 'requests @ https://example.com/r\n'
routes requirements.txt "$deep" api/deep/requirements.txt 'a==1\n' api/pyproject.toml '[project]\ndependencies = ["requests"]\n' api/uv.toml 'index-url = "x"\n'
routes requirements.txt "$deep" api/deep/requirements.txt 'a==1\n' api/pyproject.toml '[project]\ndependencies = ["requests"]\n'
routes requirements.txt "$deep" api/deep/requirements.txt 'a==1\n' api/pyproject.toml '[tool.uv.sources]\nrequests = { git = "x" }\n'
routes requirements.txt "$deep" api/deep/requirements.txt 'a==1\n' api/pyproject.toml 'not toml'
workspace='[tool.uv.workspace]\nmembers = []\n[tool.uv.pip]\nindex-url = "x"\n'
routes requirements.txt '-r a/m/requirements.txt\n' a/m/requirements.txt 'a==1\n' a/m/pyproject.toml '[project]\ndependencies = ["requests"]\n' a/pyproject.toml "$workspace"
routes requirements.txt '-r a/m/requirements.txt\n' a/m/requirements.txt 'a==1\n' a/m/pyproject.toml '[project]\ndependencies = ["b"]\n' a/pyproject.toml "$workspace"

# Links, what is not a file and what is too large.
mkdir -p "$work/py-linked/real" "$work/py-link" "$work/py-dir/uv.toml" "$work/py-big" "$work/py-utf"
printf 'a==1\n' >"$work/py-linked/real/requirements.txt"
printf -- '-r sub/requirements.txt\n' >"$work/py-linked/requirements.txt"
ln -s real "$work/py-linked/sub"
printf 'a==1\n' >"$work/py-link/other"; ln -s other "$work/py-link/requirements.txt"
head -c 1048577 /dev/zero | tr '\0' '#' >"$work/py-big/pip.conf"
printf '\xff\n' >"$work/py-utf/requirements.txt"
for project in py-linked py-link py-dir py-big py-utf; do
  compare pypi-check "$work/$project" --format json check pypi requests==2.32.0
done
# --- end pypi ---

# ---- npm ----------------------------------------------------------------------------------------

# project <name> <file> <printf format>: a project whose settings are that file
project() {
  mkdir -p "$work/$1"
  # shellcheck disable=SC2059
  printf "$3" >"$work/$1/$2"
}

for format in json terminal; do
  # chalk 5.6.1 was removed and keeps its date; 7.7.7 never was.
  for package in minimist@0.0.8 minimist@1.2.5 minimist@1.2.6 minimist@1.2.8 mkdirp@0.5.1 mkdirp@3.0.1 \
    mkdirp@7.7.7 chalk@5.6.1 chalk@5.6.2 chalk@4.1.2 \
    @acme/odd@1.0.0 @acme/odd@1.0.1 @acme/odd@1.0.2 @acme/odd@1.0.3 @acme/odd@1.0.4 @acme/odd@1.1.0 \
    @acme/odd@1.1.0+two @acme/odd@1.2.0 @acme/odd@2.0.0-rc.1 @acme/odd@2.0.0 @acme/odd@9.0.0 \
    nothere@1.0.0 broken@1.0.0 private@1.0.0 busy@1.0.0 slow@1.0.0 unrecorded@1.0.0 osv-down@0.5.6; do
    compare npm-check "$work/none" --format "$format" check npm "$package"
    compare npm-check "$work/strict" --format "$format" check npm "$package"
  done
done
compare npm-check "$work/none" --offline check npm minimist@1.2.5
for reference in minimist minimist@1 minimist@v1.2.5 @1.2.5 @acme@1.0.0 .hidden@1.0.0 'a/b@1.0.0' 'a b@1.0.0' \
  '@a/b/c@1.0.0' 'minimist@^1.2.5'; do
  compare npm-check "$work/none" check npm "$reference"
done

project rc-default .npmrc 'registry=https://npm.acme.example/\n'
project rc-scope .npmrc '@acme:registry=https://npm.acme.example/\n'
project rc-mixed .npmrc 'registry=https://npm.acme.example/\n@acme:registry=https://registry.npmjs.org/\n'
project rc-public .npmrc '# x\nregistry = "https://registry.npmjs.org/"\n//npm.acme.example/:_authToken=x\nfoo:registry=https://x.example/\n'
project rc-odd .npmrc '\357\273\277\302\240registry\t=\302\240\047https://npm.acme.example/\047 \r\n'
project rc-last .npmrc 'registry=https://npm.acme.example/\nregistry=https://registry.npmjs.org\n'
i=0
for url in 'http://registry.npmjs.org' 'HTTPS://registry.npmjs.org/' 'https://REGISTRY.npmjs.org:443/' \
  'https://user:pw@registry.npmjs.org/' 'https://registry.npmjs.org@evil.example/' 'https://registry.npmjs.org.evil.example/' \
  'https://registry.npmjs.org./' 'https://evil.example/registry.npmjs.org' 'https://evil.example#@registry.npmjs.org' \
  'https://evil.example?@registry.npmjs.org' 'https://evil.example\@registry.npmjs.org/' \
  'https://registry.npmjs.org\@evil.example/' 'https://registry.npmjs.org:x/' 'https://registry.npmjs.org /' \
  'https://registry.npmjs.org/ ; note' '//registry.npmjs.org/' 'registry.npmjs.org' '${NPM_REGISTRY}' '' 'https://registry.npmjs.org:99999/' \
  'https://registry.npmjs.org:/' 'https://registry.npmjs.org/a b' 'https://registry.npmjs.org/<x>' 'https://regi%73try.npmjs.org'; do
  i=$((i + 1))
  mkdir -p "$work/url-$i"
  printf 'registry=%s\n' "$url" >"$work/url-$i/.npmrc"
  compare npm-check "$work/url-$i" --format json check npm minimist@1.2.5
done

project ws-default pnpm-workspace.yaml 'registry: https://npm.acme.example/\n'
project ws-named pnpm-workspace.yaml 'registries:\n  default: https://npm.acme.example/\n'
project ws-scope pnpm-workspace.yaml 'registries:\n  "@acme": https://npm.acme.example/\n'
project ws-served pnpm-workspace.yaml 'registries:\n  https://npm.acme.example/:\n    scopes: ["@acme", 5, null]\n'
project ws-served-default pnpm-workspace.yaml 'registries:\n  https://npm.acme.example/:\n    scopes: ["@"]\n'
project ws-any pnpm-workspace.yaml 'registry: https://npm.acme.example/\nregistries:\n  default: https://registry.npmjs.org/\n'
project ws-public pnpm-workspace.yaml 'packages: ["a/*"]\nregistry: https://registry.npmjs.org/\ncatalog:\n  minimist: ^1\n'
project ws-null pnpm-workspace.yaml 'registry:\nregistries:\n  default: ~\n  "@acme":\n'
project ws-null-all pnpm-workspace.yaml 'registries:\n'
project ws-number pnpm-workspace.yaml 'registry: 5\n'
project ws-alias pnpm-workspace.yaml 'x: &r https://npm.acme.example/\nregistry: *r\n'
project ws-list pnpm-workspace.yaml 'registry: [a]\n'
project ws-scalar pnpm-workspace.yaml 'registries: nope\n'
project ws-top pnpm-workspace.yaml 'nope\n'
project ws-empty pnpm-workspace.yaml '# nothing\n'
project ws-broken pnpm-workspace.yaml 'registry: [\n'
project ws-twice pnpm-workspace.yaml 'registry: https://registry.npmjs.org/\nregistry: https://registry.npmjs.org/\n'
project ws-documents pnpm-workspace.yaml 'packages: []\n---\nregistry: https://npm.acme.example/\n'
project ws-over-rc pnpm-workspace.yaml 'registry: https://npm.acme.example/\n'
printf 'registry=https://registry.npmjs.org/\n' >"$work/ws-over-rc/.npmrc"

project pj-git package.json '{"dependencies":{"minimist":"github:acme/minimist"}}'
project pj-short package.json '{"devDependencies":{"minimist":"acme/minimist#v1"}}'
project pj-url package.json '{"optionalDependencies":{"minimist":"https://u:p@example.com/m.tgz"}}'
project pj-peer package.json '{"peerDependencies":{"minimist":"github:acme/minimist"},"overrides":{"mkdirp":"github:a/b"},"resolutions":{"chalk":"file:../c"}}'
project pj-range package.json '\357\273\277{"name":"a","dependencies":{"minimist":"^1.2.0","mkdirp":"catalog:","chalk":"latest","@acme/odd":" 1.0.0 "}}'
project pj-alias package.json '{"dependencies":{"minimist":"npm:other@1.0.0","aliased":"npm:mkdirp@1.0.4","o":"npm:@acme/odd@^1","chalk":"npm:chalk@^5"}}'
project pj-alias-bare package.json '{"dependencies":{"minimist":" npm:minimist","mkdirp":"npm:@acme/odd","a":"npm:","b":"npm:é@1","c":"npm:@","@acme/odd":"npm:@acme/odd"}}'
project pj-alias-away package.json '{"dependencies":{"x":"npm:minimist@github:a/b","y":"npm:@acme/odd@file:/etc"}}'
project pj-own package.json '{"dependencies":{"minimist":"workspace:*","mkdirp":"file:./local","@acme/odd":"link:packages/odd","chalk":"portal:a/../b"}}'
project pj-outside package.json '{"dependencies":{"minimist":"file:../m","mkdirp":"~/m","@acme/odd":"/abs","chalk":"./a/../../c"}}'
project pj-outside-alias package.json '{"dependencies":{"a":"npm:minimist@file:../m","b":"npm:mkdirp@./in","c":"npm:chalk@workspace:*"}}'
project pj-twice-key package.json '{"dependencies":{"minimist":"github:a/b","minimist":"1.2.5"}}'
project pj-both package.json '{"dependencies":{"minimist":"1.2.5"},"devDependencies":{"minimist":"github:a/b"}}'
project pj-twice-field package.json '{"dependencies":{},"dependencies":{}}'
project pj-null package.json '{"dependencies":null}'
project pj-value package.json '{"dependencies":{"a":1}}'
project pj-array package.json '"x"'
project pj-broken package.json '{"dependencies":'
project pj-trailing package.json '{} x'
project pj-bytes package.json '{"name":"\377"}'
project rc-bytes .npmrc 'x=\377\n'
mkdir -p "$work/rc-linked" "$work/pj-linked" "$work/rc-directory/.npmrc" "$work/rc-large" "$work/rc-dangling"
printf 'registry=https://registry.npmjs.org/\n' >"$work/rc-linked/real"; ln -s real "$work/rc-linked/.npmrc"
printf '{}' >"$work/pj-linked/real"; ln -s real "$work/pj-linked/package.json"
ln -s nowhere "$work/rc-dangling/pnpm-workspace.yaml"
head -c 1048577 /dev/zero | tr '\0' '#' >"$work/rc-large/.npmrc"

for at in "$work"/rc-* "$work"/ws-* "$work"/pj-*; do
  for package in minimist@1.2.5 mkdirp@0.5.6 @acme/odd@1.0.0 chalk@5.6.2; do
    compare npm-check "$at" --format json check npm "$package"
  done
done
compare npm-check "$work/rc-default" check npm minimist@1.2.5
# ---- end of npm ---------------------------------------------------------------------------------

# ---- docker: begin ----
# No real token or login of whoever runs this reaches either program.
unset GITHUB_TOKEN TAKA_GITHUB_API_URL "${!TAKA_REGISTRY_AUTH_@}"
img() { compare docker-check "$work/none" --format json check docker "$1"; }
for format in json terminal; do
  for image in alpine:3.19 alpine:3.18 alpine:3.17 alpine:3.21 alpine:3.22 alpine alpine:20190228 alpine:9.9.9 \
    alpine:3.16 alpine:3.15 "alpine:3.19@sha256:$(printf 'a%.0s' {1..64})" alpine:3.19@sha256:dead \
    alpine@sha256:dead alpine:latest@sha256:dead alpine:3.18@sha256:dead alpine:3.17@sha256:dead alpine:3.16@sha256:dead; do
    compare docker-check "$work/none" --format "$format" check docker "$image"
    compare docker-check "$work/strict" --format "$format" check docker "$image"
  done
done
for image in index.docker.io/library/alpine:3.19 registry-1.docker.io/library/alpine:3.19 docker.io/alpine:3.19 \
  busybox:{1..11} nothere:1 down:1 throttled:1 slow:1 forbidden:1 nothere:1@sha256:dead down:1@sha256:dead \
  nginx:1 postgres:1 python:1 mongo:1 node:20.1.0-alpine node:22.0.0-alpine node:24-alpine bitnami/redis:7.0.0 \
  quay.io/org/app:1.0.0 quay.io/org/app:1.0.0@sha256:dead quay.io/org/app:9 localhost:5000/app:1 empty.example/app:1 \
  private.example/team/app:1 open.example/team/app:1 access.example/team/app:1 notoken.example/team/app:1 \
  denied.example/team/app:1 forbid.example/team/app:1 basic.example/team/app:1 norealm.example/team/app:1 \
  bare.example/team/app:1 query.example/app:1 secret:1 evil.example/app:1 sly.example/app:1 paged.example/app:1.0.0 \
  endless.example/app:1 unknown.example/app:1 ghcr.io/acme/tools/app:1.0 ghcr.io/limited/tools/app:1.0; do
  img "$image"
done
# What is not an image reference.
for image in '${IMAGE}' 'x?y' 'x:1#2' nginx@md5:abc nginx@sha256: ../x ghcr.io//x 'user@ghcr.io/x' nginx: 'a b' x:.y ''; do
  img "$image"
done
# An image names its registry: no project setting routes it elsewhere.
compare docker-check "$work/config" --format json check docker alpine:3.19
# ghcr.io through the Packages API, and a repository that points the API elsewhere.
mkdir -p "$work/elsewhere"
printf 'github: { api_url: "https://evil.example" }\n' >"$work/elsewhere/.taka.yaml"
for owner in acme limited noscope broken untagged gone; do
  GITHUB_TOKEN=gh-secret-token compare docker-check "$work/none" --format json check docker "ghcr.io/$owner/tools/app:1.0"
done
GITHUB_TOKEN=gh-secret-token compare docker-check "$work/elsewhere" --format json check docker ghcr.io/acme/tools/app:1.0
GITHUB_TOKEN=gh-secret-token compare docker-check "$work/none" --format json check docker alpine:3.19
GITHUB_TOKEN= compare docker-check "$work/none" --format json check docker ghcr.io/acme/tools/app:1.0
GITHUB_TOKEN=gh-secret-token TAKA_GITHUB_API_URL=https://evil.example \
  compare docker-check "$work/elsewhere" --format json check docker ghcr.io/acme/tools/app:1.0

# Fake logins: the same answer, and no token or password in the output or on disk.
compare_secret() {
  count=$((count + 1))
  (
    compare_one "$count" "$@"
    if grep -rqaE 'secret-token|sekret|c2VrcmV0|dXNlcjpzZWtyZXQ' "$work/case-$count-blood"* "$work/case-$count.blood".*; then
      echo "SECRET LEFT BEHIND: $*"
    fi
  ) >"$work/result-$count" 2>&1 &
  if ((count % 8 == 0)); then wait; fi
}
login() { compare_secret docker-check "$work/none" --format json check docker "$1"; }
for image in private.example/team/app:1 private.example/team/app:1@sha256:dead; do
  TAKA_REGISTRY_AUTH_X=private.example=user:sekret login "$image"
  TAKA_REGISTRY_AUTH_X=PRIVATE.Example=user:sekret login "$image"
  TAKA_REGISTRY_AUTH_X=private.example.evil=user:sekret login "$image"
  TAKA_REGISTRY_AUTH_X=other.example=user:sekret login "$image"
done
TAKA_REGISTRY_AUTH_X=user:sekret login private.example/team/app:1
TAKA_REGISTRY_AUTH_A=sekret TAKA_REGISTRY_AUTH_B=private.example=user:sekret login private.example/team/app:1
TAKA_REGISTRY_AUTH_B=sekret TAKA_REGISTRY_AUTH_A=private.example=user:sekret login private.example/team/app:1
TAKA_REGISTRY_AUTH_X=private.example=user:sekret login open.example/team/app:1
TAKA_REGISTRY_AUTH_X=registry-1.docker.io=user:sekret login secret:1
TAKA_REGISTRY_AUTH_X=Docker.IO=user:sekret login secret:1
TAKA_REGISTRY_AUTH_X=index.docker.io=user:sekret login secret:1
TAKA_REGISTRY_AUTH_X=docker.io=user:sekret login alpine:3.19
TAKA_REGISTRY_AUTH_X=docker.io=user:sekret login open.example/team/app:1
for image in denied.example/team/app:1 notoken.example/team/app:1 access.example/team/app:1 query.example/app:1; do
  login "$image"
done
GITHUB_TOKEN=gh-secret-token login ghcr.io/acme/tools/app:1.0

# Offline: on an empty cache, then on what a run with a token stored.
compare_offline() {
  count=$((count + 1))
  (
    local at="$work/case-$count"
    for one in blood rust; do
      for turn in online offline; do
        local code=0 flags=()
        [ "$turn" = offline ] && flags=(--offline)
        (cd "$work/none" && HOME="$at-$one" TAKA_TEST_FIXTURES="$fixtures/docker-check" "${!one}" check "${flags[@]+"${flags[@]}"}" docker "$1") \
          >>"$at.$one.out" 2>>"$at.$one.err" || code=$?
        echo "exit $code" >>"$at.$one.err"
      done
    done
    if diff -u "$at.rust.out" "$at.blood.out" && diff -u "$at.rust.err" "$at.blood.err"; then echo identical; else echo "DIFFERENT: offline $1"; fi
    if grep -rqaE 'secret-token' "$at-blood" "$at.blood".*; then echo "SECRET LEFT BEHIND: $1"; fi
  ) >"$work/result-$count" 2>&1 &
  if ((count % 8 == 0)); then wait; fi
}
for image in alpine:3.19 alpine:3.19@sha256:dead busybox:1 private.example/team/app:1 open.example/team/app:1 \
  paged.example/app:1.0.0; do
  compare_offline "$image"
done
compare docker-check "$work/none" --offline --format json check docker alpine:3.19
# ---- docker: end ----

# --- github-actions ---------------------------------------------------------------------------
# Left out: `acme/osvemptyid`, an advisory with an empty id. Here the check is incomplete (exit 1, as
# `check_tests.blood` says); the Rust version says unknown (exit 3).
sha() { local i out=''; for i in {1..20}; do out+=$1; done; echo "$out"; }
mkdir -p "$work/ghe" "$work/ghe-user" "$work/ghe-http" "$work/ghe-port" "$work/waits"
printf 'github: {api_url: "https://ghe.example/api/v3/"}\n' >"$work/ghe/.taka.yaml"
printf 'github: {api_url: "https://api.github.com@ghe.example/api/v3"}\n' >"$work/ghe-user/.taka.yaml"
printf 'github: {api_url: "http://ghe.example/api/v3"}\n' >"$work/ghe-http/.taka.yaml"
printf 'github: {api_url: "https://:443"}\n' >"$work/ghe-port/.taka.yaml"

for format in json terminal; do
  for ref in acme/clean@v2.0.0 acme/clean@v3.0.0 acme/clean@v3 acme/clean@v2.1.0 acme/clean@v2 acme/clean@main \
    acme/clean@latest acme/clean@releases/v1 acme/clean@v9.9.9 "acme/clean@$(sha 02)" "acme/clean@$(sha 03)" \
    "acme/clean@$(sha 77)" acme/clean/sub/path@v2.0.0 ACME/Clean@v2.0.0 acme/old@v1.0.0 \
    acme/tool@v1.0.0 acme/tool@1.3.0 acme/tool@v1.3.1 acme/tool@v1.4 acme/tool@v1.4.0 acme/tool@v2.0.0 \
    acme/tool@v2.0.0-rc1 acme/tool@v2.0.0-beta acme/tool@v3.0.0 acme/tool@v3.0.1 acme/tool@v4 acme/tool@v4.6.0 \
    acme/tool@v5.0.0 acme/tool@v6.0.0 acme/tool@v6.0.0-hotfix "acme/tool@$(sha 20)" "acme/tool@$(sha 14)" \
    "acme/git@$(sha a1)" "acme/git@$(sha ab)" "acme/git@$(sha AB)" "acme/git@$(sha ac)" "acme/git@$(sha ad)" \
    "acme/git@$(sha bb)" "acme/git@$(sha a3)" acme/git@v1.0.0 acme/before@v1.0.0 acme/before@v2.0.0 \
    acme/evil@v1.0.0 acme/pager@v1.0.0 acme/mute@v1.0.0; do
    compare compare-actions "$work/none" --format "$format" check github-actions "$ref"
    compare compare-actions "$work/strict" --format "$format" check github-actions "$ref"
  done
  for name in limited limited429 down private forbidden busy gone badsha badshape leaves relative endless slow \
    norecord reldown baddate nocommitdate osvdown osvbad osvnoid osvendless; do
    compare compare-actions "$work/none" --format "$format" check github-actions "acme/$name@v1.0.0"
  done
  compare compare-actions-nokev "$work/none" --format "$format" check github-actions acme/tool@v1.0.0
  compare mixed "$work/none" --format "$format" check github-actions actions/checkout@v4.2.2
  compare mixed "$work/none" --format "$format" check github-actions tj-actions/changed-files@v45.0.0
  compare mixed "$work/none" --format "$format" check github-actions tj-actions/changed-files@v46.0.1
done
for project in ghe ghe-user ghe-http ghe-port; do
  compare compare-actions "$work/$project" --format json check github-actions acme/clean@v2.0.0
done
# Refused, and nothing is asked.
for ref in actions/checkout checkout@v4 ./local/action docker://nginx:1.27 "docker://nginx@sha256:$(sha aa)" \
  acme/..@v1 ../x@v1 acme/clean@../x 'acme/clean@v1 x' acme/clean@ @v1 acme/clean@v1@v2 'ac me/clean@v1' acme/clean@v1?x; do
  compare compare-actions "$work/none" check github-actions "$ref"
done
compare compare-actions "$work/none" --offline --format json check github-actions acme/clean@v2.0.0

# The token: sent to GitHub's API and to a URL the user named, and to no other.
export GITHUB_TOKEN=fake-token
compare compare-actions "$work/none" --format json check github-actions acme/token@v1.0.0
compare compare-actions "$work/none" --format json check github-actions acme/limited@v1.0.0
compare compare-actions "$work/ghe" --format json check github-actions acme/clean@v2.0.0
export TAKA_GITHUB_API_URL=https://ghe.example/api/v3/
compare compare-actions "$work/ghe" --format json check github-actions acme/clean@v2.0.0
export TAKA_GITHUB_API_URL=https://other.example
compare compare-actions "$work/ghe" --format json check github-actions acme/clean@v2.0.0
unset TAKA_GITHUB_API_URL
export GITHUB_TOKEN=
compare compare-actions "$work/none" --format json check github-actions acme/token@v1.0.0
unset GITHUB_TOKEN
# --- end of github-actions --------------------------------------------------------------------

wait
same=$(grep -lx identical "$work"/result-* | wc -l | tr -d ' ')
grep -Lx identical "$work"/result-* | while read -r one; do cat "$one"; done
echo "$same/$count identical"
[ "$same" -eq "$count" ]
