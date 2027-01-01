"""Writes the repositories that `compare-scan.sh` scans, one directory each, besides the fixtures."""
import pathlib
import sys

CASES = {
    "dockerfile-words": {
        "Dockerfile": "# syntax=docker/dockerfile:1\n# escape=`\n\nARG V=3\nfrom --platform=linux/arm64 alpine:3.19 as Base\n"
        "FROM alpine:${V}\nFROM scratch\nFROM base\nFROM `\n  debian:12 `\n  # a comment\n  AS two\n"
        "COPY --from=two /a /b\nCOPY --chown=1 --from=busybox:1 /a /b\nCOPY --from=0 /a /b\n"
        "RUN --mount=type=bind,from=golang:1.22,target=/x --mount='type=cache,from=\"rust:1\"' ls\n"
        "FROM\nFROM UPPER/Case\nFROM a b c d\nRUN --mount=type=cache ls\n",
        "app.Dockerfile": "FROM alpine@sha256:" + "a" * 64 + "\nFROM alpine:3.19@sha256:" + "b" * 64 + "\n",
        "Dockerfile.dev": "\ufeffFROM alpine:3.19 \\\n\nFROM x\r\nFROM node:20\r\n",
        "dockerfile": "FROM ignored:1\n",
        "a-b/Dockerfile": "FROM debian:12\n",
        "a/Dockerfile": "FROM debian:12\n",
        ".git/Dockerfile": "FROM hidden:1\n",
    },
    "dockerfile-heredocs": {
        "Dockerfile": "FROM alpine:3.19 AS one\nRUN <<EOF\nFROM inside:1\nEOF\nRUN 3<<-'A' cat <<\"B\"\n\tx\n\tA\nFROM y:1\nB\n"
        "COPY <<END /x\nFROM never:1\nRUN echo \"use <<EOF\"\nFROM after:1 AS late\nFROM late\nFROM one\nRUN cat << SP\nz\nSP\nFROM last:1\n",
        "Dockerfile.odd": "RUN <<EOF <<EOF\na\nEOF\nb\nEOF\nFROM alpine:3.19\nADD <<'' /x\nRUN cat <<'E\nFROM q:1\nE\n"
        "RUN echo 'a\\' <<X\nFROM r:1\nX\nRUN echo \\\n  FROM s:1\nFROM t:1 \\",
    },
    "compose": {
        "compose.yaml": "x-a: &a\n  image: redis:7\nservices:\n  one:\n    <<: *a\n  two: &two\n    image: &i postgres:16\n  three:\n    image: *i\n"
        "  four:\n    <<: [*a, *two]\n    image: nginx:1.25\n  five:\n  six:\n    build: .\n  seven:\n    image:\n  eight:\n    image: ${X:-alpine}\n"
        "---\nservices:\n  nine:\n    image: \"mysql:8\"\n---\nservices:\n",
        "docker-compose.prod.yml": "services:\n  a:\n    image: 12\n",
        "docker-compose.yml": "services: [a]\n",
        "compose.list.yaml": "- services\n",
        "compose.empty.yaml": "",
        "compose.broken.yaml": "services: {a: [\n",
        "compose.multi.yml": "services:\n  a:\n    image: 'alpine:3.19'\n  b: {image: 'busybox:1'}\n",
        "compose.bom.yml": "\ufeffservices:\n  a:\n    image: alpine:3.19\n",
    },
    "ignored": {
        ".taka.yaml": "ignore:\n  paths: ['vendor/**', '*/skip/Dockerfile', 'a[']\n",
        "vendor/x/Dockerfile": "FROM a:1\n",
        "a/skip/Dockerfile": "FROM a:1\n",
        "a/b/skip/Dockerfile": "FROM kept:1\n",
    },
    "empty": {"README.md": "nothing\n"},
}


# --- GitHub Actions -------------------------------------------------------------------------------

WF = ".github/workflows/ci.yml"
LOCK = ".github/workflows/actions.lock"
A40, B40 = "11bd71901bbe5b1630ceea73d27597364c9af683", "A" * 40


def steps(*uses):
    return "jobs:\n  a:\n    runs-on: x\n    steps:\n" + "".join(f"      - uses: {u}\n" for u in uses)


def lock(*entries, version="v0.0.3"):
    body = "".join(f"  '{name}':\n    commit: 'sha1-{commit}'\n    owner_id: 1\n" for name, commit in entries)
    return f"version: '{version}'\ndependencies:\n{body}"


CASES.update({
    "actions-refs": {
        WF: steps(
            "actions/checkout@v4", f"actions/checkout@{A40} # v4.2.2", f'"actions/checkout@{A40}" # v5.0.0 kept',
            f"'actions/checkout@{B40}'   #v4.2.1", f"actions/checkout@{A40}", f"actions/checkout@{A40} # pinned",
            f"actions/checkout@{A40} # 4.2.2", f"actions/checkout@{A40} # vNext", f"actions/checkout@{A40} # v",
            f"actions/checkout@{A40}\t#\tv4.2.2", "actions/setup-node@v4 # v9.9.9", "Actions/Checkout@v4.2.2",
            "tj-actions/changed-files/sub/dir@v45.0.0", "some/action@main", "some/action@releases/v1+build.2",
            "./local", "./.github/workflows/x.yml", "docker://alpine:3.19", "docker://ghcr.io/a/b@sha256:" + "a" * 64,
            "docker://", "docker://${X}", "a/b", "a@v1", "../b@v1", "a/..@v1", "a/b@", "a/b@../x", "a/b@v1?x=1",
            '"a/b@v1#x"', "a/b@%2e%2e", "a/b@v1@v2", "/b@v1", "a//x@v1", "a/b/@v1", "é/b@v1", "a/b@é",
            "${{ matrix.action }}", '""', "'  '", "../x", ".", ".hidden/repo@v1",
        )
        + f"      - {{uses: actions/checkout@{A40}}} # v4.2.2\n      - {{uses: a/b@v1, id: x}} # v2\n"
        + "  b:\n    uses: octo-org/shared/.github/workflows/r.yml@v1.2.0\n  c:\n    uses: ./r.yml\n",
        "action.yml": "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n",
        "d/e/action.yaml": "runs:\n  using: docker\n  image: docker://alpine:3.19\n",
        "f/action.yml": "runs:\n  using: docker\n  image: Dockerfile\n",
        "g/action.yml": "runs:\n  image: 'docker://'\n",
        "my-action.yml": steps("no/file@v1"),
        "ci.yml": steps("no/file@v1"),
        ".github/workflows/sub/ci.yml": steps("no/file@v1"),
        ".github/workflows/UP.YML": steps("no/file@v1"),
        ".github/workflows/.yml": steps("no/file@v1"),
        "x/.github/workflows/ci.yml": steps("no/file@v1"),
        "x/.github/workflows/actions.lock": "nonsense",
        ".github/workflows/two.yaml": steps("actions/setup-node@v5"),
    },
    "actions-images-forms": {
        WF: "jobs:\n  a:\n    container: node:20\n    services:\n      db:\n        image: postgres:16.2\n"
        "      short: redis:7\n      none: {}\n      empty: ''\n      number: 5\n      nul:\n      list: [x]\n"
        "      flag: {image: true}\n      blank: {image: '  '}\n"
        "  b:\n    container:\n      image: ghcr.io/astral-sh/uv:0.4.0\n      env: {uses: a/b@v1}\n"
        "  c:\n    container: ${{ matrix.image }}\n    services: ${{ fromJSON(needs.x.outputs.s) }}\n"
        "  d:\n    container: ''\n    services: ''\n  e:\n    container: 12\n    services: true\n"
        "  f:\n    container: [node]\n    services: [node]\n  g:\n  h: 5\n  i:\n    container: {image: [x]}\n"
        "  j:\n    container: UPPER/Case\n    services: {x: 'a b'}\nservices: {x: nope}\ncontainer: nope\n",
        ".github/workflows/seq.yml": "jobs:\n- container: x\n",
        ".github/workflows/scalar.yml": "jobs\n",
        ".github/workflows/empty.yml": "",
        ".github/workflows/nul.yml": "~\n",
    },
    # A merge inside a merge, and keys that are aliases.
    "yaml-aliases": {
        "a/compose.yaml": "x-base: &base {image: 'nginx:1.0'}\nx-a: &a {<<: *base}\nx-b: &b {image: 'redis:7.0'}\n"
        "services:\n  s: {<<: [*a, *b]}\n  t: {<<: [*b, *a]}\n",
        "b/compose.yaml": "x: &k image\ny: &s services\n*s :\n  a:\n    *k : 'nginx:1.0'\n",
        ".github/workflows/a.yml": "env: {A: &u uses, B: &c container}\njobs:\n  a:\n    *c : 'alpine:3.19'\n"
        "    steps:\n      - *u : actions/checkout@v4\n",
        "pnpm-lock.yaml": "lockfileVersion: '9.0'\nx: &k packages\n*k :\n  a@1.0.0: {}\n",
    },
    "actions-yaml": {
        WF: "x: &s\n  uses: actions/checkout@v4\ny: &c node:18\njobs:\n  a:\n    steps: [*s, *s]\n    container: *c\n"
        "  b:\n    steps:\n      - <<: *s\n      - <<: *s\n        uses: actions/setup-node@v4\n"
        "  c:\n    <<: {container: 'redis:7', services: {q: 'nats:2'}}\n  d: &d\n    container:\n      image: &i mongo:7\n"
        "  e: *d\n  f:\n    services:\n      one: &one {image: *i}\n      two: *one\n"
        "k: &k uses\nz:\n  *k : a/b@v1\n",
        ".github/workflows/docs.yml": "- uses: a/b@v1\n---\njobs: {a: {container: 'x:1'}}\n---\n- uses: c/d@v1\n---\n",
        ".github/workflows/text.yml": "jobs:\n  a:\n    container: >-\n      node\n      :1\n  b:\n    container: |\n\n      node:2\n"
        "  c:\n    container:\n      \"node:3\\x41\"\n  d:\n    container: node\n      :4\n  e:\n    container: # why\n      # more\n"
        "      'node:''5'\n  f:\n    steps:\n      - uses: >\n          a/b@v1\n      - uses:\n          c/d@v1 # x\n"
        "      - {uses: \"e/f@\\x76\"} # v1\n      - uses: \"a/b@\\\n          v2\"\n",
        ".github/workflows/odd.yml": "\ufeff%YAML 1.2\n---\njobs:\r\n  a:\r\n    steps:\r\n      - uses: actions/checkout@v4\r\n",
        ".github/workflows/tags.yml": "a: !foo {uses: a/b@v1}\nb: !x [{uses: e/f@v1}]\nc:\n  ? [a]\n  : {uses: c/d@v1}\n"
        "  ~: {uses: g/h@v1}\n  uses: {nested: {uses: i/j@v1}}\n",
        ".github/workflows/order.yml": "[{uses: a/b@v2}, {uses: a/b@v1}, {uses: a/b@v2}, {uses: A/a@v1}]\n",
        ".github/workflows/scalars.yml": "x:\n" + "".join(
            f"  - uses: {v}\n" for v in [
                "12", "1.5", "true", "TRUE", "tRue", "yes", "y", "on", "0x1f", "0o17", "0b11", "012", "08", "+12", "-1",
                "1_000", "1e5", "1.", ".5", "~", "NULL", "2024-01-01", '"12"', "!!str 5", "!x abc", "! 12", "!!str",
                "12:30", '""', "1_0.5", "_1", "1__0", "inf", "nan", "!!int 5", "!!bool yes", "v1", "e5", "0x",
            ]
        ),
    },
    "actions-errors": {
        ".github/workflows/syntax.yml": "jobs: {a: [\n",
        ".github/workflows/tab.yml": "uses: a/b@v1\n\tx: 1\n",
        ".github/workflows/duplicate.yml": "a: 1\na: 2\n",
        ".github/workflows/alias.yml": "jobs:\n  a: {container: *nope}\n",
        ".github/workflows/recursive.yml": "a: &x [*x]\n",
        ".github/workflows/merge.yml": "y:\n  <<: 5\n  uses: a/b@v1\n",
        ".github/workflows/bomb.yml": "a: &a [a,a,a,a,a,a,a,a,a]\n" + "".join(
            f"{n}: &{n} [{','.join(['*' + p] * 9)}]\n" for p, n in zip("abcdefg", "bcdefgh")
        ) + "uses: a/b@v1\n",
        ".github/workflows/deep.yml": "a: " + "[" * 5000 + "]" * 5000 + "\n",
        ".github/workflows/large.yml": "#" * (1024 * 1024 + 1),
        ".github/workflows/bytes.yml": b"\xff\n",
        ".github/workflows/merge-null.yml": "y:\n  <<: ~\n  uses: a/b@v1\n",
        ".github/workflows/merge-seq.yml": "y:\n  <<: [x]\n",
        ".github/workflows/fine.yml": steps("actions/checkout@v4"),
        "action.yml": "a: [\n",
    },
    "actions-lock": {
        WF: steps("actions/checkout@v7.0.1", f"actions/setup-node@{A40}", "some/action@main", "not-an-action",
                  "docker://alpine:3.19", "a/b/sub@v1"),
        LOCK: lock(
            ("actions/checkout@v7.0.1", "3d" * 20), (f"actions/setup-node@{A40}", "b" * 40), ("some/action@main", B40),
            ("actions/cache@v4.0.0", "13" * 20), ("a/b/sub@v1", "c" * 40), ("d/e@" + "d" * 40, "d" * 40),
            ("docker://busybox:1", "e" * 40), ("./local", "f" * 40), ("garbage", "1" * 40), ("A/Case@v1", "2" * 40),
        ),
    },
    "actions-lock-docs": {
        WF: steps("a/b@v1", "c/d@v1"),
        LOCK: "version: v9\n---\nversion: 'v0.0.3'\nx: &e {commit: sha1-" + "a" * 40 + "}\ndependencies:\n  a/b@v1: *e\n"
        "  c/d@v1: {<<: *e}\n---\nversion: v0.0.3\ndependencies:\n  a/b@v1:\n    commit: \"sha1-" + "b" * 40 + "\"\n---\n",
    },
    "actions-disabled-docker": {
        ".taka.yaml": "ecosystems:\n  docker: {enabled: false}\n",
        WF: "jobs:\n  a:\n    container: node:20\n    steps:\n      - uses: docker://alpine:3\n      - uses: a/b@v1\n",
        LOCK: lock(("docker://busybox:1", "e" * 40)),
    },
    "actions-disabled": {
        ".taka.yaml": "ecosystems:\n  github-actions: {enabled: false}\n",
        WF: "jobs:\n  a:\n    container: node:20\n",
        LOCK: "nonsense",
    },
    "actions-ignored": {
        ".taka.yaml": "ignore:\n  paths: ['.github/workflows/actions.lock', 'vendor/**']\n",
        WF: steps("a/b@v1"),
        "vendor/action.yml": steps("no/file@v1"),
        LOCK: "nonsense",
    },
})
for name, text in {
    "version": lock(("a/b@v1", "a" * 40), version="v0.1.0"), "number": "version: 1\n", "empty": "",
    "comment": "# nothing\n", "noversion": "x: 1\n", "nullversion": "version:\n", "nodeps": "version: v0.0.3\n",
    "nulldeps": "version: v0.0.3\ndependencies:\n", "emptydeps": "version: v0.0.3\ndependencies: {}\n",
    "listdeps": "version: v0.0.3\ndependencies: []\n", "seq": "- a\n", "scalar": "v0.0.3\n",
    "nullentry": "version: v0.0.3\ndependencies:\n  a/b@v1:\n",
    "nocommit": "version: v0.0.3\ndependencies:\n  a/b@v1: {}\n",
    "nullcommit": "version: v0.0.3\ndependencies:\n  a/b@v1: {commit: }\n",
    "shortsha": "version: v0.0.3\ndependencies:\n  z/z@v1: {commit: 5}\n  a/b@v1:\n    commit: sha1-abc\n",
    "sha256": lock(("a/b@v1", "a" * 64)), "noprefix": "version: v0.0.3\ndependencies:\n  a/b@v1: {commit: " + "a" * 40 + "}\n",
    "broken": "version: v0.0.3\ndependencies: {\n", "laterversion": "version: v0.0.3\n---\nversion: v9\n",
    "large": "version: v0.0.3\n#" + "#" * (1024 * 1024) + "\n",
}.items():
    CASES[f"actions-lock-{name}"] = {WF: steps("a/b@v1"), LOCK: text}

# These are asked of `http/compare-actions`: tags, releases, archived flags and advisories.
S = {n: n * 20 for n in ["01", "02", "03", "09", "10", "20", "21", "50", "a1", "a2"]}
CASES.update({
    "actions-api-moved": {
        WF: steps(
            f"acme/tool@{S['50']} # v5.0.0", f"acme/tool@{S['10']} # v5.0.0", f"acme/tool@{S['20']} # v2.0.0",
            f"acme/tool@{S['21']} # v2.0.0-rc1", f"acme/tool@{S['50']} # v9.9.9", f"acme/tool@{S['50']} # v5",
            f"acme/tool@{S['50']}", "acme/tool@v4", "acme/tool@v5.0.0", "acme/git@v1.0.0",
            f"acme/git@{S['a2'].upper()} # v1.1.0", f"acme/git@{S['a1']}", f"acme/clean@{S['01']} # v2.0.0",
            f"acme/clean@{S['02']}", "acme/clean@v2", "acme/clean@main", "ACME/Clean@v3", f"acme/old@{S['09']} # v1.0.0",
        ),
    },
    "actions-api-failures": {
        WF: steps(*[
            f"acme/{n}@{S['01']} # v1.0.0" for n in [
                "limited", "down", "private", "forbidden", "busy", "gone", "badsha", "badshape", "slow", "norecord",
                "reldown", "baddate", "nocommitdate", "osvdown", "osvbad", "endless", "pager", "relative",
            ]
        ]),
    },
    "actions-api-lock": {
        WF: steps("acme/clean@main", "acme/tool@v4", "acme/git@v1.0.0"),
        LOCK: lock(("acme/clean@main", S["03"]), ("acme/tool@v4", S["10"]), ("acme/git@v1.0.0", S["a1"]),
                   ("acme/old@v1.0.0", S["09"])),
    },
})


# ---- pypi ----------------------------------------------------------------------------------------------
PY = "https://pypi.org/simple"


def py_package(name, version="1.0", source='registry = "%s"' % PY, rest=""):
    return f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = {{ {source} }}\n{rest}'


def py_project(dependencies, rest=""):
    return f"[project]\ndependencies = [{dependencies}]\n{rest}"


PY_REQUIREMENTS = r"""# a comment
-r requirements/base.txt
-c constraints.txt
-e ./local
./wheels/a.whl
--no-binary :all:
Typing_Extensions[x, y] == 4.1.0 ; python_version < "3.9"  # why
hashed==1.0 \
    --hash=sha256:aa \
    --hash=sha256:bb
    # via
    #   httpx
    #   requests
direct==2.0
    # via
    #   -r requirements.in
    #   requests
own==3.0 # via my-app (pyproject.toml)
inline==4.0 # via requests
loose>=1.0
wild==1.*
bare
url-dep @ https://token:secret@example.com/url-dep.tar.gz
git+https://token@example.com/o/repo.git@v1#egg=from_git[x]&subdirectory=a
-e git+https://token@example.com
git+git@example.com:org/private.git
git@example.com:org/scp.git
https://example.com/dir/?token=1
hg+https://user@example.com
above==5.0
./vendor/x.whl
    # via foo
under==6.0 # via requests
-e ./pkg
    # via -r requirements.in
--editable=git+https://example.com/e#egg=edited
file:./a.tar.gz
a\b
x.tar.gz
x.zip
named @ ./local/path
marked==1.0 ; platform_release >= "1/2"
triple===1.0
paren (==2.0)
dangling==1 --hash
weird==abc
plus==+1
???
[x]
==1.0
requests==2.31.0 # via-nothing
"quoted"==1
-egg-like
--pre
last==9.0 \
""" + "spaced == 2.1  \t--hash sha256:cc\nlast==9.0 \\\n"

CASES.update({
    "pypi-requirements": {
        "requirements.txt": PY_REQUIREMENTS,
        "requirements/base.txt": "\ufeffbase==1.0\r\nbase-two==2.0 \\\r\n\r\nafter==1\r\n",
        "constraints.txt": "pinned-only==1.0\n",
        "app/constraints-dev.txt": "pinned-only==1.0\n",
        "app/requirements-dev.txt": "dev==1.0\n",
        "deep/requirements/constraints.txt": "installed==1.0\n",
        "requirements/sub/base.txt": "not-read==1.0\n",
        "notes.txt": "not-read==1.0\n",
        "comment/requirements.txt": "a==1.0 \\\n# note \\\n--index-url https://example.com/simple\n",
        "via/requirements.txt": "# via before\na==1\n    # via\nb==1\n    #   c\n    # via x\n    #   ./here\nc==1  # via\n# not indented\n    #   d\n",
    },
    # The Rust version leaves out a path that is not the project's.
    "pypi-outside": {"requirements.txt": "file:///abs/a\n~/a\n-e ../b\n/opt/c.whl\nd==1.0\n"},
    "pypi-indexes": {
        f"{at}/requirements.txt": f"a==1.0\n{option}\n"
        for at, option in enumerate([
            "--index-url https://example.com/simple", "--extra-index-url=https://example.com/simple",
            "--find-links ./wheels", "-ihttps://example.com/simple", "--prefer-binary --extra-index-url x",
            "--no-index --find-links=./wheels", "--pre --pypi-url=https://example.com/simple",
            "--prefer-binary -i https://example.com/simple", "--pre -f ./wheels", "'--index-url' x",
            "--index\\-url x", "--no-index", "--trusted-host example.com", "b==1 -i x",
        ])
    },
    # pip takes an abbreviated option: a known difference, see the report.
    "pypi-abbreviated-index": {"requirements.txt": "a==1.0\n--index https://example.com/simple\n"},
    # The Rust version does not say that it does not read the included file.
    "pypi-unread": {
        "f/requirements.txt": "-r missing.txt\nsecret-q==1\n",
        "g/requirements.txt": "-r ../../outside.txt\nsecret-r==1\n",
        "h/requirements.txt": "-r https://example.com/r.txt\nsecret-s==1\n",
        "i/requirements.txt": "-r /etc/r.txt\nsecret-t==1\n",
        "j/requirements.txt": "-r base.in\nsecret-u==1\n",
        "j/base.in": "b==1\n",
        "n/requirements.txt": "-r ~/x.txt\nsecret-x==1\n",
    },
    "pypi-includes": {
        "a/requirements.txt": "--index-url https://example.com\n-r requirements/base.txt\nsecret-a==1\n",
        "a/requirements/base.txt": "secret-b==1\n-c ../requirements-pins.txt\n",
        "a/requirements-pins.txt": "secret-c==1\n",
        "b/requirements.txt": "--requirement=requirements-base.txt\nsecret-d==1\n",
        "b/requirements-base.txt": "-f ./wheels\nsecret-e==1\n",
        "c/requirements.txt": "-i https://example.com\n-r \"requirements-q.txt\"\n--constraint='requirements-s.txt'\n"
        "-r \"requirements two.txt\"\n-rrequirements-t.txt\n",
        "c/requirements-q.txt": "secret-h==1\n",
        "c/requirements-s.txt": "secret-i==1\n",
        "c/requirements two.txt": "secret-n==1\n",
        "c/requirements-t.txt": "secret-p==1\n",
        "d/requirements.txt": "-c constraints.txt\nsecret-j==1\n",
        "d/constraints.txt": "--index-url https://example.com\nsecret-k==1\n",
        "e/requirements.txt": "-r requirements-common.txt\npublic==1\n",
        "e/requirements-private.txt": "-r requirements-common.txt\n-i https://example.com\n",
        "e/requirements-common.txt": "secret-common==1\n",
        "k/requirements.txt": "-r requirements-loop.txt\nlooped==1\n",
        "k/requirements-loop.txt": "-r requirements.txt\nlooped-two==1\n",
        "l/requirements.txt": "-r requirements-big.txt\nsecret-v==1\n",
        "l/requirements-big.txt": "#" * (1 << 20) + "\n",
        "m/requirements.txt": b"secret-w==1\n\xff\n",
    },
    "pypi-settings": {
        "p/pyproject.toml": '[tool.uv.pip]\nextra-index-url = ["https://example.com"]\n',
        "p/sub/requirements.txt": "secret-l==1\n",
        "p/sub/pyproject.toml": py_project('"kept==1"'),
        "q/pyproject.toml": "not toml",
        "q/requirements.txt": "secret-m==1\n",
        "q/sub/pyproject.toml": py_project('"under-broken==1"'),
        "r/pyproject.toml": '[tool.uv.pip]\nindex-url = "https://example.com"\n',
        "r/requirements.txt": "-r ../requirements-r.txt\n",
        "requirements-r.txt": "secret-o==1\n",
        "s/pip.conf": "[global]\nindex_url = https://example.com\n",
        "s/pyproject.toml": py_project('"secret-pip==1"'),
        "s/requirements.txt": "secret-pip-two==1\n",
        "t/pip.ini": "[install]\n  FIND-LINKS: ./wheels\n",
        "t/requirements.txt": "secret-ini==1\n",
        "u/pip.conf": "[global]\n--extra-index-url=x\n",
        "u/requirements.txt": "secret-dash==1\n",
        "v/pip.conf": "[global]\ntimeout = 3\n# index-url = x\n",
        "v/requirements.txt": "public==1\n",
        "w/uv.toml": '[[index]]\nurl = "https://example.com"\n',
        "w/pyproject.toml": py_project('"secret-uv==1"'),
        "x/uv.toml": '[pip]\nfind-links = ["a"]\n',
        "x/requirements.txt": "secret-uv-pip==1\n",
        "y/uv.toml": "index-url = \n",
        "y/requirements.txt": "secret-broken-uv==1\n",
        "z/uv.toml": "sources = 3\n",
        "z/requirements.txt": "secret-shape==1\n",
        "a1/uv.toml": 'no-cache = true\nconstraint-dependencies = ["a<2"]\n',
        "a1/requirements.txt": "public-two==1\n",
        "b1/pip.conf": b"\xff",
        "b1/requirements.txt": "secret-unread==1\n",
        "c1/pyproject.toml": '[[tool.uv.index]]\nurl = "x"\nexplicit = true\n',
        "c1/uv.lock": "version = 1\n" + py_package("requests", "2.32.0"),
        "d1/uv.toml": "index = []\n",
        "d1/uv.lock": "version = 1\n" + py_package("requests", "2.32.0"),
    },
    "pypi-manifest": {
        "pyproject.toml": """[project]
name = "My.App"
dependencies = [
    "Exact==1.0",  # why
    "loose>=1", "fork", "sibling", "my-app[x]",
    "git+https://token@example.com/o/bare", "  spaced==1.1  ",
    "requests @ https://example.com/r.whl",
    '''multi==1''',
    3,
]
[project.optional-dependencies]
z = ["last==1"]
x = ["extra===2.0", "outside", "inside", "marked==1.0 ; os_name == 'posix'"]
[dependency-groups]
dev = ["grouped==3.0", { include-group = "other" }]
"a.b" = ["dotted-group==1"]
[tool.uv.sources]
fork = [{ git = "https://example.com/fork", marker = "x" }, { index = "y" }]
sibling = { workspace = true }
outside = { path = "../elsewhere" }
Inside = { path = "./pkgs/inside" }
""",
        "inline/pyproject.toml": 'project.dependencies = ["dotted==1"]\nproject.optional-dependencies = { x = ["in-table==1",\n"second==1"] }\ndependency-groups = { d = ["grouped==1"] }\n',
        "table/pyproject.toml": 'project = { name = "a", dependencies = ["inline==1"] }\n',
        "sub/pyproject.toml": "[project.optional-dependencies]\n",
        "empty/pyproject.toml": "",
        "bom/pyproject.toml": "\ufeff" + py_project('"bommed==1"'),
        "crlf/pyproject.toml": '[project]\r\ndependencies = [\r\n"crlf==1",\r\n]\r\n',
        "index/pyproject.toml": py_project('"a==1"', '[[tool.uv.index]]\nurl = "https://example.com"\n'),
        "index-url/pyproject.toml": py_project('"a==1"', '[tool.uv]\nindex-url = "https://example.com"\n'),
        "links/pyproject.toml": py_project('"a==1"', "[tool.uv]\nfind-links = []\n"),
        "pip/pyproject.toml": py_project('"a==1"', "[tool.uv.pip.pip]\nindex = 1\n"),
        "poetry/pyproject.toml": '[tool.poetry.dependencies]\nrequests = "^2"\n',
    },
    "pypi-manifest-errors": {
        f"{at}/pyproject.toml": text
        for at, text in enumerate([
            "a = \n", "project = 3\n", "[project]\nname = 3\n", '[project]\n\ndependencies = "a"\n',
            "[project]\noptional-dependencies = []\n", "[project.optional-dependencies]\nx = 1\n",
            "dependency-groups = 1\n", "[dependency-groups]\ndev = {}\n", "tool = 1\n", "[tool]\nuv = 1\n",
            "[tool.uv]\n\nsources = []\n", "[tool.uv]\npip = 1\n", "[tool.uv.pip]\nsources = 1\n",
            '[project]\nname = "a"\nname = "b"\n', '[project]\ndependencies = ["a==1"\n',
        ])
    },
    "pypi-lock": {
        "uv.lock": 'version = 1\nrequires-python = ">=3.12"\n'
        + py_package("public", rest='sdist = { url = "https://files.pythonhosted.org/packages/public-1.0.tar.gz", hash = "sha256:aa" }\nwheels = [{ url = "https://files.pythonhosted.org/packages/public-1.0-py3-none-any.whl", hash = "sha256:bb" }]\n')
        + py_package("Wheel_Only", rest='wheels = [\n { url = "https://files.pythonhosted.org/packages/a/wheel_only-1.0-py3-none-any.whl" },\n { url = "https://files.pythonhosted.org/packages/b/wheel_only-1.0-py3-none-any.whl", hash = "sha256:cc" },\n]\n')
        + py_package("slash", source='registry = "%s//"' % PY)
        + py_package("mirror", source='registry = "https://example.com/simple"')
        + py_package("git", source='git = "https://example.com/r"')
        + py_package("url", source='url = "https://example.com/a.tar.gz"')
        + py_package("outside", source='directory = "../elsewhere"')
        + py_package("member", source='editable = "packages/member"')
        + py_package("root", source='virtual = "."', rest='dependencies = [{ name = "public" }, { name = "twice", version = "2.0" }]\n'
                     '[package.optional-dependencies]\nx = [{ name = "slash" }]\n[package.dev-dependencies]\ndev = [{ name = "mirror" }]\n')
        + py_package("twice", "1.0") + py_package("twice", "2.0")
        + '[[package]]\nname = "no-version"\nsource = { registry = "%s" }\n' % PY
        + '[manifest]\nrequirements = [{ name = "wheel.only" }]\n[manifest.dependency-groups]\ng = [{ name = "git" }]\n',
        "inline/uv.lock": 'version = 1\npackage = [\n  { name = "inline", version = "1", source = { registry = "%s" } },\n]\n' % PY,
        "empty/uv.lock": "version = 1\n",
    },
    "pypi-lock-errors": {
        **{f"{at}/uv.lock": text for at, text in enumerate([
            "version = 2\n", "not toml", "", 'version = "1"\n', 'version = 1\n[[package]]\nversion = "1"\nsource = {}\n',
            'version = 1\n[[package]]\nname = "a"\n', "version = 1\npackage = 1\n",
            'version = 1\n[[package]]\nname = "a"\nsource = 1\n',
            "version = 1\n" + py_package("a", rest="dependencies = [{}]\n"),
            "version = 1\n" + py_package("a", rest="sdist = { hash = 1 }\n"),
            "version = 1\n" + py_package("a", rest="wheels = [1]\n"),
            "version = 1\n[manifest]\nrequirements = 1\n",
        ])},
        "0/pyproject.toml": py_project('"requests==2.32.0", "loose"'),
        "1/sub/pyproject.toml": py_project('"requests==2.32.0", "git+https://example.com/x"'),
        "big/uv.lock": b"#" * (32 << 20) + b"\n",
        "big/pyproject.toml": py_project('"requests==2.32.0"'),
    },
    "pypi-paired": {
        "uv.lock": "version = 1\n" + py_package("a") + py_package("low", "1.4") + py_package("fits", "1.4")
        + py_package("wild", "1.4") + py_package("tilde", "2.0") + py_package("ne", "1.4") + py_package("le", "1.4")
        + py_package("gt", "1.4") + py_package("lt", "1.4") + py_package("none", "1.4") + py_package("both", "1.0")
        + py_package("private", source='git = "x"') + py_package("shadow") + py_package("held", source='git = "x"')
        + py_package("member", "0", 'editable = "m"', 'dependencies = [{ name = "a" }, { name = "both" }]\n'),
        "pyproject.toml": py_project(
            '"added", "member", "member @ https://example.com/m", "low>=2", "fits[x] (~=1.2, !=1.3) ; os_name == \'posix\'", "wild==1.*", '
            '"tilde~=2", "ne!=1.4", "le<=1.4.0", "gt >1.4", "lt<2,>=1", "none", "private", "shadow", "held", "pinned==7"',
            '[tool.uv.sources]\nshadow = { git = "y" }\nheld = { git = "x" }\n'),
        "m/pyproject.toml": py_project('"a>=1", "both<0.5"', '[dependency-groups]\nd = ["A==9"]\n'),
        "unlisted/pyproject.toml": py_project('"a", "only-here==1"'),
    },
    "pypi-workspace": {
        "w/pyproject.toml": '[tool.uv.workspace]\nmembers = ["m"]\n[tool.uv.sources]\nsecret-f = { git = "x" }\nlocal = { path = "libs/local" }\nback = { git = "x" }\n',
        "w/m/pyproject.toml": py_project('"secret-f", "local", "back"', "[tool.uv.sources]\nback = { workspace = true }\n"),
        "w/m/deep/pyproject.toml": py_project('"secret-f"'),
        "x/pyproject.toml": '[tool.uv.workspace]\nmembers = ["m"]\n[tool.uv.pip]\nextra-index-url = ["x"]\n',
        "x/m/pyproject.toml": py_project('"secret-g==1"'),
        "y/pyproject.toml": '[tool.uv.workspace]\nmembers = ["../z"]\n',
        "y/uv.lock": "version = 1\n" + py_package("dep") + py_package("z", source='editable = "../z"', rest='dependencies = [{ name = "dep" }]\n')
        + py_package("m", source='editable = "m"'),
        # Two manifests must not declare one locked package: which takes it follows the order of the walk,
        # which the Rust version does not sort.
        "y/m/pyproject.toml": py_project('"other"'),
        "z/pyproject.toml": py_project('"dep"'),
    },
})
# ---- end of pypi ---------------------------------------------------------------------------------------

# ---- cargo ----
# Directories named `cargo-*` are scanned with the recorded answers of `http/cargo`.

_IO = "registry+https://github.com/rust-lang/crates.io-index"
_GOOD = "743bd48c283afc0388f9b8827b976905fb217ad9e647fae3a379a9283c4def2c"
_BAD = "0" * 64


def _pkg(name, version, source=_IO, checksum=_BAD, deps=None):
    text = f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
    if source:
        text += f'source = "{source}"\n'
    if checksum and source:
        text += f'checksum = "{checksum}"\n'
    if deps is not None:
        text += "dependencies = [\n" + "".join(f' "{d}",\n' for d in deps) + "]\n"
    return text


def _lock(*packages, version=4, tail=""):
    return f"version = {version}\n" + "".join(packages) + tail


def _own(name, deps=()):
    return _pkg(name, "0.1.0", None, None, list(deps))


def _man(name, body=""):
    return f'[package]\nname = "{name}"\nversion = "0.1.0"\n{body}'


def _deps(text):
    return "[dependencies]\n" + text


_FORMS = """[package]
name = "forms"

[dependencies]
serde = "1"
time = "=0.3.47"
smallvec = { version = " = 1.6.0 " }
inexact = "=1.2"
prerelease = "=1.0.0-alpha.1+build"
two = "=1.0.0, <2"
empty = ""
none = { features = ["x"] }
number = 1
list = ["1"]
when = 1979-05-27
"quoted-key" = '1.0'
renamed = { package = "real_name", version = "1" }
named-number = { package = 3, version = "1" }
own = { path = "sub" }
own-back = { path = "sub/../sub/./x//" }
up = { path = "../up" }
absolute = { path = "/etc" }
home = { path = "~/x" }
path-number = { path = 1, version = "1" }
git = { git = "https://git.example/x", version = "1" }
git-inside = { git = "https://git.example/x", path = "sub" }
other = { registry = "mine", version = "=1.0.0" }
crates-io = { registry = "crates-io", version = "=1.0.0" }
registry-number = { registry = 1, version = "1" }
index = { registry-index = "https://example.com", version = "1" }
inherited = { workspace = true }
inherited-path = { workspace = true, path = "../up" }
inherited-git = { workspace = true, git = "x" }
dotted.version = "2"
dotted.features = ["a"]

[dependencies.table]
version = "=1.0.1"

[dependencies.deep.nested]
x = 1

[build_dependencies]
old-build = "1"

[dev_dependencies]
old-dev = "1"

[target.'cfg(unix)'.dependencies]
libc = "0.2"

[target.'cfg(unix)'.dev-dependencies.late]
version = "1"

[target.x86_64-pc-windows-gnu]
build-dependencies = { winapi = "0.3", "a.b" = "1" }

[workspace.dependencies]
shared = "=1.0.0"

[workspace.dependencies.shared-table]
git = "x"
"""

CARGO = {
    "cargo-forms": {
        "Cargo.toml": _FORMS,
        "inline/Cargo.toml": 'dependencies = { serde = "1", time = { version = "=0.3.47" } }\ntarget = { x = { dependencies = { a = "1" } } }\n'
        'workspace.dependencies.b = "1"\n',
        "spread/Cargo.toml": 'dependencies.serde.features = []\n\n\ndependencies.serde.version = "1"\n[dependencies.time.a]\n[dependencies.time]\nversion = "1"\n',
        "multiline/Cargo.toml": '[dependencies]\nserde = {\n  version = "1",\n}\nx = """=1.0.0"""\ny = "=\\u0031.0.0"\nz = "\\u00a0=\\u30001.0.0 "\n',
        "bom/Cargo.toml": "\ufeff" + _deps('serde = "1"\n'),
        "crlf/Cargo.toml": '[dependencies]\r\n# c\r\n\r\nserde = "1"\r\n',
        "empty/Cargo.toml": "",
        "none/Cargo.toml": "workspace = {}\n[target]\n[dependencies]\n",
        ".cargo/Cargo.toml": _deps('serde = "1"\n'),
        "lower/cargo.toml": "not read\n",
        "x/Cargo.toml.orig": "not read\n",
    },
    "cargo-errors": {
        "syntax/Cargo.toml": "[dependencies]\nserde = \n",
        "twice/Cargo.toml": '[dependencies]\na = "1"\na = "2"\n',
        "deps/Cargo.toml": "dependencies = 5\n",
        "dev/Cargo.toml": '\ndev-dependencies = "x"\n',
        "alias/Cargo.toml": '[dev-dependencies]\na = "1"\n[dev_dependencies]\nb = "1"\n',
        "alias-in/Cargo.toml": '\n[target.x]\n[target.x.build-dependencies]\na = "1"\n[target.x.build_dependencies]\nb = "1"\n',
        "target/Cargo.toml": "target = 1\n",
        "target-of/Cargo.toml": '[target]\nx = "y"\n',
        "target-deps/Cargo.toml": "[target.x]\ndependencies = true\n",
        "workspace/Cargo.toml": 'workspace = "x"\n',
        "utf8/Cargo.toml": b"\xff\n",
        "large/Cargo.toml": "#" * (1024 * 1024 + 1),
        "boms/Cargo.toml": "\ufeff\ufeff[dependencies]\n",
        "bad-config/.cargo/config.toml": "[source\n",
        "bad-config/Cargo.toml": _deps('serde = "1"\n'),
        "v2/Cargo.lock": _lock(version=2),
        "v5/Cargo.lock": _lock(version=5),
        "no-version/Cargo.lock": _pkg("a", "1.0.0"),
        "text-version/Cargo.lock": 'version = "4"\n',
        "empty-lock/Cargo.lock": "",
        "package-number/Cargo.lock": "version = 4\npackage = 1\n",
        "package-item/Cargo.lock": "version = 4\npackage = [1]\n",
        "no-name/Cargo.lock": 'version = 4\n[[package]]\nversion = "1"\n',
        "no-own-version/Cargo.lock": 'version = 4\n[[package]]\nname = "a"\n',
        "name-number/Cargo.lock": 'version = 4\n[[package]]\nname = 1\nversion = "1"\n',
        "source-number/Cargo.lock": 'version = 4\n[[package]]\nname = "a"\nversion = "1"\nsource = 1\n',
        "checksum-number/Cargo.lock": 'version = 4\n[[package]]\nname = "a"\nversion = "1"\nchecksum = 1\n',
        "deps-text/Cargo.lock": 'version = 4\n[[package]]\nname = "a"\nversion = "1"\ndependencies = "x"\n',
        "deps-number/Cargo.lock": 'version = 4\n[[package]]\nname = "a"\nversion = "1"\ndependencies = [1]\n',
        "patch-number/Cargo.lock": "version = 4\npatch = 1\n",
        "broken/Cargo.lock": "version = 4\n[[package]\n",
        "dangling/Cargo.lock": _lock(_own("a", ["gone"])),
        "ambiguous/Cargo.lock": _lock(_own("a", ["b"]), _pkg("b", "1.0.0"), _pkg("b", "2.0.0")),
        "ambiguous-source/Cargo.lock": _lock(_own("a", ["b 1.0.0"]), _pkg("b", "1.0.0"), _pkg("b", "1.0.0", "git+u#1")),
        "two-paths/Cargo.lock": _lock(_own("a", ["a 0.1.0"]), _own("a")),
        # What an unread lock file covers is not read as lockless.
        "refused/Cargo.lock": _lock(version=2),
        "refused/Cargo.toml": _man("app", _deps('serde = "1"\ntime = "=0.3.47"\n')),
        "refused/sub/Cargo.toml": _deps('a = "1"\n'),
        # What cannot be read may patch any name.
        "unread/Cargo.toml": "[workspace\n",
        "unread/m/Cargo.toml": _man("m", _deps('serde = "1"\n')),
        "unread-lock/Cargo.toml": _man("app", _deps('time = "0.3"\n')),
        "unread-lock/m/Cargo.toml": b"\xff",
        "unread-lock/Cargo.lock": _lock(_own("app", ["time"]), _pkg("time", "0.3.47")),
    },
    "cargo-lock": {
        "Cargo.toml": _man("app", _deps('time = "0.3"\nsmallvec = "1.6"\nserde_json = "1"\nrand = "0.8"\nold = { package = "bytes", version = "1" }\n'
                                       'sec = { git = "https://git.example/sec" }\nabsent = "1"\nexact = "=9.9.9"\nlib = { path = "lib" }\nbad = "nonsense"\n'
                                       'mine = { registry = "mine", version = "1" }\nunderscore_name = "1"\n')
                            + '[dev-dependencies]\ntime = "=0.3.47"\n[build-dependencies]\ntime = "0.2"\n'),
        "lib/Cargo.toml": _man("lib", _deps('syn = "2"\nrand = "0.9"\n')),
        "Cargo.lock": _lock(
            _own("app", ["bytes", "lib", "rand 0.8.5", "sec", "serde-json", "smallvec", "time", "underscore-name", "mine 1.0.0 (registry+https://x/y)"]),
            _own("lib", ["syn", "rand 0.9.0"]),
            _pkg("bytes", "1.0.0", deps=["itoa"]),
            _pkg("itoa", "1.0.0"),
            _pkg("rand", "0.8.5"),
            _pkg("rand", "0.9.0"),
            _pkg("rand", "0.7.0"),
            _pkg("sec", "0.1.0", "git+https://git.example/sec?branch=a(b)#0123", None),
            _pkg("serde-json", "1.0.0"),
            _pkg("serde_json", "2.0.0"),
            _pkg("smallvec", "1.6.0", checksum="1a55ca5f3b68e41c979bf8c46a6f1da892ca4db8f94023ce0bd32407573b1ac0"),
            _pkg("syn", "2.0.0", "sparse+https://index.crates.io/", None),
            _pkg("time", "0.3.47", checksum=_GOOD),
            _pkg("underscore-name", "not-a-version"),
            _pkg("mine", "1.0.0", "registry+https://x/y"),
            _pkg("absent2", "1.0.0", deps=["bytes 1.0.0", "bytes 1.0.0 (registry+https://github.com/rust-lang/crates.io-index#abc) extra"]),
        ),
        # The checksum is not the one crates.io lists, and a yanked version.
        "sum/Cargo.toml": _man("s", _deps('time = "0.3"\n')),
        "sum/Cargo.lock": _lock(_own("s", ["time"]), _pkg("time", "0.3.47")),
        "yanked/Cargo.toml": _man("y", _deps('time = "0.3"\n')),
        "yanked/Cargo.lock": _lock(_own("y", ["time"]), _pkg("time", "0.3.50", checksum="5e3cd1bb2f84f20374ba5900f0fa59f9125e23a6f1537b7ea87696972b04a80a")),
        # Written other ways.
        "inline/Cargo.lock": 'version = 3\npackage = [\n  { name = "a", version = "0.1.0", dependencies = ["b"] },\n  { name = "b", version = "1.0.0", source = "' + _IO + '" },\n]\n',
        "inline/Cargo.toml": _man("a", _deps('b = "1"\n')),
        "odd/Cargo.lock": "\ufeff# c\r\nversion = 3\r\n[[package]]\r\nversion = '1.0.0'\r\n\"name\" = \"z\"\r\nsource = '" + _IO + "'\r\n[package.extra]\r\nname = 1\r\n"
        "[[package]]\r\nname = \"app\"\r\nversion = \"0.1.0\"\r\n[metadata]\r\na = 1\r\n",
        # A lock file alone, and without its root manifest.
        "alone/Cargo.lock": _lock(_own("a", ["b"]), _pkg("b", "1.0.0", deps=["c"]), _pkg("c", "1.0.0")),
        "virtual/Cargo.lock": _lock(_own("m", ["b"]), _pkg("b", "1.0.0")),
        "virtual/m/Cargo.toml": _man("m", _deps('b = "1"\n')),
    },
    "cargo-workspaces": {
        "globs/Cargo.toml": '[workspace]\nmembers = ["./crates/*/", "named", "gone/../named", "a[", "deep/**"]\nexclude = ["crates/out", "./deep/no/"]\n'
        '[workspace.dependencies]\ntime = "=0.3.47"\nunused = "1"\n',
        "globs/Cargo.lock": _lock(_own("a", ["time"]), _own("n", ["time"]), _pkg("time", "0.3.47")),
        "globs/crates/a/Cargo.toml": _man("a", _deps('time.workspace = true\n')),
        "globs/crates/new/Cargo.toml": _man("new", _deps('time = "0.3"\nfresh = "1"\n')),
        "globs/crates/out/Cargo.toml": _man("out", _deps('time = "0.3"\n')),
        "globs/crates/a/inner/Cargo.toml": _man("inner", _deps('time = "0.3"\n')),
        "globs/deep/no/x/Cargo.toml": _man("x", _deps('time = "0.3"\n')),
        "globs/named/Cargo.toml": _man("n", _deps('time = "0.3.1"\n')),
        # A member written without a pattern has no manifest.
        "skipped/Cargo.toml": _man("s", '[workspace]\nmembers = ["hidden"]\n' + _deps('time = "0.3"\n')),
        "skipped/Cargo.lock": _lock(_own("s", ["time"]), _pkg("time", "0.3.47")),
        "outside-member/Cargo.toml": _man("s", '[workspace]\nmembers = ["../elsewhere"]\n' + _deps('time = "0.3"\n')),
        "outside-member/Cargo.lock": _lock(_own("s", ["time"]), _pkg("time", "0.3.47")),
        # A lock member whose manifest was not read, with the name of a path outside.
        "missing/Cargo.toml": _man("app", _deps('time = "0.3"\nshared = { path = "../../shared" }\n')),
        "missing/Cargo.lock": _lock(_own("app", ["time", "shared", "lost"]), _own("shared", ["a"]), _own("lost", ["b"]), _pkg("time", "0.3.47"), _pkg("a", "1.0.0"), _pkg("b", "1.0.0")),
        "added/Cargo.toml": _man("app", '[workspace]\nmembers = ["n"]\n' + _deps('time = "0.3"\n')),
        "added/Cargo.lock": _lock(_own("app", ["time"]), _pkg("time", "0.3.47")),
        "added/n/Cargo.toml": _man("zzz"),
        "unused-patch/Cargo.toml": _man("app", _deps('time = "0.3"\n')),
        "unused-patch/Cargo.lock": _lock(_own("app", ["time"]), _pkg("time", "0.3.47"), tail='\n[[patch.unused]]\nname = "q"\nversion = "1.0.0"\n'),
        # Nested: nothing above the nearest workspace speaks.
        "nested/Cargo.toml": '[workspace]\nmembers = ["in"]\n',
        "nested/Cargo.lock": _lock(_own("in", ["time"]), _pkg("time", "0.3.47")),
        "nested/in/Cargo.toml": _man("in", '[workspace]\n' + _deps('time = "0.3"\n')),
        # A member outside the directory of its workspace.
        "pointer/ws/Cargo.toml": '[workspace]\nmembers = []\n[patch.crates-io]\ntime = { git = "x" }\n',
        "pointer/m/Cargo.toml": _man("m", 'workspace = "../ws"\n' + _deps('time = "0.3"\nserde = "1"\n')),
        "pointer/gone/Cargo.toml": _man("g", 'workspace = "../nowhere"\n' + _deps('serde = "1"\n')),
        "pointer/out/Cargo.toml": _man("o", 'workspace = "../../../.."\n' + _deps('serde = "1"\n')),
        "pointer/bad/Cargo.toml": b"\xff",
        "pointer/to-bad/Cargo.toml": _man("t", 'workspace = "../bad"\n' + _deps('serde = "1"\n')),
    },
    "cargo-patches": {
        "patch/Cargo.toml": _man("app", _deps('time = "0.3"\nsmall_vec = "1"\nserde = "1"\nbytes = "1"\nsyn = "2"\n')
                                  + '[patch.crates-io]\ntime = { git = "x" }\nalias = { git = "x", package = "small-vec" }\n'
                                  '[patch."https://git.example/x"]\nserde = { path = "v" }\n'
                                  '[replace]\n"https://github.com/rust-lang/crates.io-index#bytes:1.0.0" = { git = "x" }\n"syn@2.0.0" = { git = "x" }\n'),
        "patch/Cargo.lock": _lock(_own("app", ["time", "small-vec", "serde", "bytes", "syn"]),
                                  _pkg("time", "0.3.47", "git+x#1", None), _pkg("small-vec", "1.0.0"), _pkg("serde", "1.0.0"), _pkg("bytes", "1.0.0"), _pkg("syn", "2.0.0", "git+x#1", None)),
        "patch/sub/Cargo.toml": _deps('time = "0.3"\nserde = "=1.0.0"\nother = "1"\n'),
        "below/Cargo.toml": _man("app", '[workspace]\nmembers = ["m"]\n' + _deps('time = "0.3"\n')),
        "below/Cargo.lock": _lock(_own("app", ["time"]), _own("m", ["time"]), _pkg("time", "0.3.47")),
        "below/m/Cargo.toml": _man("m", _deps('time = "0.3"\n') + '[patch.crates-io]\nzz = { path = "z" }\n'),
        # Patched or replaced by a path that leaves the root: locked without a source.
        "away/Cargo.toml": _man("app", _deps('a = "1"\nb = "1"\n') + '[patch.crates-io]\na = { path = "../../a" }\n[replace]\n"b:1.0.0" = { path = "../../b" }\n'),
        "away/Cargo.lock": _lock(_own("app", ["a", "b"]), _own("a", ["c"]), _own("b"), _pkg("c", "1.0.0")),
        "config-patch/.cargo/config.toml": '[patch.crates-io]\ntime = { git = "x" }\n',
        "config-patch/Cargo.toml": _man("app", _deps('time = "0.3"\nserde = "1"\n')),
        "config-patch/Cargo.lock": _lock(_own("app", ["time", "serde"]), _pkg("time", "0.3.47"), _pkg("serde", "1.0.0")),
        "config-away/.cargo/config": '[patch.crates-io]\na = { path = "../../a" }\n',
        "config-away/p/Cargo.toml": _man("app", _deps('a = "1"\n')),
        "config-away/p/Cargo.lock": _lock(_own("app", ["a"]), _own("a")),
        "source/.cargo/config.toml": '[source.crates-io]\nreplace-with = "m"\n',
        "source/Cargo.toml": _man("app", _deps('time = "0.3"\nserde = "1"\n')),
        "source/Cargo.lock": _lock(_own("app", ["time"]), _pkg("time", "0.3.47")),
        "source/free/Cargo.toml": _man("f", '[workspace]\n' + _deps('serde = "=1.0.0"\n')),
        "paths/.cargo/config.toml": 'paths = ["x"]\n',
        "paths/Cargo.toml": _man("app", _deps('time = "0.3"\nserde = "1"\n')),
        "paths/Cargo.lock": _lock(_own("app", ["time"]), _pkg("time", "0.3.47")),
        "include/.cargo/config.toml": 'include = "x.toml"\n',
        "include/p/Cargo.toml": _man("app", _deps('time = "0.3"\n')),
        "include/p/Cargo.lock": _lock(_own("app", ["time"]), _pkg("time", "0.3.47")),
        # A configuration below the lock file does not replace for it.
        "deeper/Cargo.toml": _man("app", _deps('time = "0.3"\n')),
        "deeper/Cargo.lock": _lock(_own("app", ["time"]), _pkg("time", "0.3.47")),
        "deeper/x/.cargo/config.toml": '[source.crates-io]\nregistry = "x"\n',
        "harmless/.cargo/config.toml": '[build]\njobs = 1\n[source.other]\nregistry = "x"\n',
        "harmless/Cargo.toml": _man("app", _deps('time = "0.3"\n')),
        "harmless/Cargo.lock": _lock(_own("app", ["time"]), _pkg("time", "0.3.47")),
        "harmless/config.toml": "[\n",
    },
    "cargo-limits": {
        "Cargo.toml": _man("app", _deps('time = "0.3"\nsmallvec = "' + "1." * 200 + '"\n')
                            + "".join(f"[target.t{i:03}.dependencies]\ntime = \"0.3\"\n" for i in range(101))),
        "Cargo.lock": _lock(_own("app", ["time", "smallvec"]), _pkg("time", "0.3.47"), _pkg("smallvec", "1.6.0")),
        "many/Cargo.toml": _man("m", _deps('time = ">=0.1"\n')),
        "many/Cargo.lock": _lock(_own("m", []), *[_pkg("time", f"0.{i}.0") for i in range(105)]),
    },
}
CASES.update(CARGO)
# ---- end cargo ----

# ---- npm and pnpm ----

def _npm_cases():
    import json
    j = json.dumps
    pub = "https://registry.npmjs.org/"
    priv = "https://npm.acme.example/"

    def entry(version=None, url=pub, integrity="sha512-a", **more):
        found = {"version": version, "resolved": url, "integrity": integrity, **more}
        return {k: v for k, v in found.items() if v is not None}

    def lock(packages, version=3):
        for key, one in packages.items():
            # Its own archive, unless the case gives another URL.
            if isinstance(one, dict) and one.get("resolved") == pub:
                name = one.get("name") or key.split("node_modules/")[-1]
                one["resolved"] = f"{pub}{name}/-/{name.split('/')[-1]}-{one.get('version')}.tgz"
        return j({"name": "app", "lockfileVersion": version, "packages": packages}, indent=2)

    def manifest(**sections):
        return j({"name": "app", **sections}, indent=2)

    specs = {
        "exact": "1.2.3", "pre": "1.0.0-rc.1+build", "spaced": " \u00a01.0.0 ", "range": "^1.0.0", "partial": "1.2",
        "star": "*", "empty": "", "tag": "latest", "v": "v1.0.0", "eq": "=1.0.0", "ws": "workspace:*",
        "inner": "file:./lib", "link": "link:lib", "portal": "portal:../outside", "dot": "./x", "up": "../x",
        "abs": "/etc/x", "home": "~/x", "tilde": "~1.0.0", "git": "git+ssh://git@acme.example/r.git#v1",
        "url": "https://user:secret@acme.example/a.tgz", "short": "acme/repo", "cat": "catalog:", "cat2": "catalog:old",
        "alias": "npm:real@1.0.0", "alias-scoped": "npm:@s/real@^2", "alias-bare": "npm:real", "alias-scoped-bare": "npm:@s/real",
        "alias-empty": "npm:", "alias-git": "npm:real@github:a/b", "file-tilde": "file:~/x", "file-out": "file:a/../../x",
    }
    yield "npm-specs", {
        "package.json": "\ufeff" + manifest(dependencies=specs, devDependencies={"exact": "2.0.0", "dev": "3.0.0"},
                                           optionalDependencies={"opt": "1.0.0"}, peerDependencies={"peer": "1.0.0"}),
        "sub/package.json": '{"dependencies": {"b": "1.0.0", "a": "file:../x", "b": "2.0.0"},\n "other": [{"deep": 1}]}',
        "one/package.json": '{"dependencies":{"a":"1.0.0","b":"1.0.0"},\n"devDependencies"\n:\n{\n"c"\n:\n"1.0.0"}}',
        "none/package.json": "{}",
        "node_modules/x/package.json": manifest(dependencies={"hidden": "1.0.0"}),
    }
    bad = {
        "broken": '{"dependencies": {', "empty": "", "list": '{"dependencies": ["a"]}', "number": '{"dependencies": {"a": 1}}',
        "null": '{"dependencies": null}', "trail": "{} {}", "text": '"x"', "twice": '{"dependencies": {}, "dependencies": {}}',
        "escaped": '{"dependencies": {"a\\u0062": "1.0.0"}}', "comma": '{"name": "a",}',
    }
    files = {f"{name}/package.json": text for name, text in bad.items()}
    files["broken/below/package.json"] = manifest(dependencies={"a": "1.0.0"})
    files["ok/package.json"] = manifest(dependencies={"a": "1.0.0"})
    files["latin/package.json"] = b'{"name": "\xe9"}'
    files["big/package.json"] = manifest(description="x" * (1 << 20))
    yield "npm-bad-manifests", files

    packages = {
        "": {"dependencies": {"a": "^1.0.0", "@s/b": "1.0.0", "alias": "npm:real@1.0.0", "ws": "*", "gone": "1.0.0",
                              "git": "github:a/b", "nores": "1.0.0", "tgz": "file:vendor/t.tgz", "far": "file:../far.tgz"},
             "devDependencies": {"d": "1.0.0"}, "optionalDependencies": {"o": "1.0.0"}},
        "node_modules/a": entry("1.1.0", dependencies={"t": "1.0.0"}),
        "node_modules/@s/b": entry("1.0.0", url="http://REGISTRY.npmjs.org:443/@s/b/-/b-1.0.0.tgz"),
        "node_modules/alias": entry("1.0.0", name="real"),
        "node_modules/ws": {"resolved": "packages/ws", "link": True},
        "node_modules/out": {"resolved": "../out", "link": True},
        "node_modules/nowhere": {"link": True},
        "node_modules/git": entry("1.0.0", url="git+ssh://git@acme.example/x.git"),
        "node_modules/nores": entry("1.0.0", url=None, integrity=None),
        "node_modules/@acme/nores": entry("1.0.0", url=None),
        "node_modules/tgz": entry("1.0.0", url="file:vendor/t.tgz", bundleDependencies=True),
        "node_modules/tgz/node_modules/inside": entry("1.0.0", url=None, inBundle=True),
        "node_modules/tgz/node_modules/inside/node_modules/deeper": entry("1.0.0", url=None, inBundle=True),
        "node_modules/far": entry("1.0.0", url="file:../far.tgz"),
        "node_modules/far/node_modules/kid": entry("1.0.0", url=None, inBundle=True),
        "node_modules/d": entry("1.0.0", dev=True), "node_modules/o": entry("not-a-version", optional=True),
        "node_modules/t": entry("1.0.0"), "node_modules/a/node_modules/t": entry("2.0.0", url=priv + "t.tgz"),
        "node_modules/evil": entry("1.0.0", url="https://registry.npmjs.org.evil.example/e.tgz"),
        "node_modules/user": entry("1.0.0", url="https://registry.npmjs.org@evil.example/e.tgz"),
        "node_modules/nover": {},
        "packages/ws": {"name": "ws", "version": "1.0.0", "dependencies": {"a": "^1.0.0", "t": "1.0.0", "only": "1.0.0"}},
        "packages/ws/node_modules/only": entry("1.0.0"),
        "../outside": {"dependencies": {"a": "1.0.0"}},
    }
    top = dict(packages[""]["dependencies"], range="^1.0.0", d="1.0.0", o="1.0.0", t="1.0.0")
    yield "npm-lock-forms", {
        "package-lock.json": "\ufeff" + lock(packages),
        "package.json": manifest(dependencies=top),
        "packages/ws/package.json": manifest(dependencies={"a": "^1.0.0", "t": "1.0.0", "only": "1.0.0"}),
    }
    yield "npm-lock-unlisted", {
        # What the lock file's importer does not list is matched by version or range.
        "package-lock.json": lock({"": {}, "node_modules/x": entry("1.2.5"), "node_modules/y": entry("2.0.0"),
                                   "node_modules/y/node_modules/x": entry("1.9.0"), "node_modules/z": entry("1.0.0"),
                                   "node_modules/w": entry("1.0.0"), "node_modules/q": entry("1.0.0", url=priv + "q")}),
        "package.json": manifest(dependencies={"x": "1.2", "y": "^1.0.0", "z": "latest", "w": "1.0.0", "q": "1.0.0",
                                               "none": "^1"}, devDependencies={"x": "^1.3", "z": "*", "y": "2.0.0"}),
    }
    yield "npm-lock-foreign-declared", {
        # A public package of the same name does not speak for a foreign declaration.
        "package-lock.json": lock({"": {"dependencies": {"a": "x"}}, "node_modules/a": entry("1.0.0")}),
        "package.json": manifest(dependencies={"a": "github:o/a"}),
    }
    yield "npm-lock-two", {
        "package-lock.json": lock({"": {"dependencies": {"a": "1.0.0"}}, "node_modules/a": entry("1.0.0"),
                                   "sub": {"dependencies": {"b": "1.0.0"}}, "sub/node_modules/b": entry("1.0.0")}, 2),
        "npm-shrinkwrap.json": lock({"": {"dependencies": {"a": "1.0.1"}}, "node_modules/a": entry("1.0.1")}),
        "package.json": manifest(dependencies={"a": "^1.0.0", "c": "^1"}),
        "sub/package.json": manifest(dependencies={"b": "1.0.0", "e": "^1"}),
    }
    # Two lock files speak for one manifest: the order of the two entries is that of the walk.
    yield "npm-lock-two-for-one", {
        "package-lock.json": lock({"": {}, "sub": {"dependencies": {"b": "1.0.0"}}, "sub/node_modules/b": entry("1.0.0")}),
        "sub/package-lock.json": lock({"": {"dependencies": {"b": "1.0.0"}}, "node_modules/b": entry("1.0.0")}),
        "sub/package.json": manifest(dependencies={"b": "1.0.0"}),
    }
    bad_locks = {
        "v1": lock({}, 1), "v4": lock({}, 4), "nover": '{"packages": {}}', "nopkg": '{"lockfileVersion": 3}',
        "broken": '{"lockfileVersion": 3, "packages": {', "float": '{"lockfileVersion": 3.0, "packages": {}}',
        "entry": lock({"node_modules/a": 1}), "name": lock({"node_modules/a": {"name": 1}}),
        "link": lock({"node_modules/a": {"link": None}}), "deps": lock({"node_modules/a": {"dependencies": 1}}),
        "escaped": '{"lockfileVersion": 3, "packages": {"node_modules/a\\u0062": {}}}',
        "deep": lock({"a/" * 101 + "x": {}}), "long": lock({"x" * 5000: {}}), "empty": "",
        "twice": '{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "version": "1.0.0"}}}',
    }
    files = {}
    for name, text in bad_locks.items():
        files[f"{name}/package-lock.json"] = text
        files[f"{name}/package.json"] = manifest(dependencies={"a": "1.0.0", "b": "^1", "c": "github:o/c"})
        files[f"{name}/below/package.json"] = manifest(dependencies={"d": "1.0.0"})
    yield "npm-bad-locks", files
    yield "npm-repeated-keys", {
        "package-lock.json": '{"lockfileVersion": 3, "packages": {"": {},\n"node_modules/a": {"version": "1.0.0"},\n'
                             '"node_modules/a": {"version": "2.0.0"}}}',
    }
    npmrc = "; comment\n@acme:registry=https://npm.acme.example/\n@ok:registry = 'https://registry.npmjs.org/'\nfoo\n"
    yield "npm-settings", {
        ".npmrc": "\ufeff" + npmrc,
        "package.json": manifest(dependencies={"@acme/a": "1.0.0", "@ok/a": "1.0.0", "plain": "^1"}),
        "p/.npmrc": "registry=https://npm.acme.example/\n@acme:registry=https://registry.npmjs.org/\n",
        "p/q/package.json": manifest(dependencies={"@acme/a": "1.0.0", "@ok/a": "1.0.0", "plain": "1.0.0"}),
        "p/q/package-lock.json": lock({"": {}, "node_modules/said": entry("1.0.0"), "node_modules/unsaid": entry("1.0.0", url=None),
                                       "node_modules/unsaid/node_modules/k": entry("1.0.0", url=pub + "k/-/k-1.0.0.tgz", inBundle=True),
                                       "node_modules/said/node_modules/k2": entry("1.0.0", url=None, inBundle=True)}),
        "w/pnpm-workspace.yaml": "packages: ['*']\nregistries:\n  default: https://registry.npmjs.org/\n"
                                 "  '@acme': https://npm.acme.example/\n  https://npm.other.example/: {scopes: ['@other']}\n"
                                 "  https://registry.npmjs.org/: {scopes: ['@acme', '@fine']}\n",
        "w/package.json": manifest(dependencies={"@acme/a": "1.0.0", "@other/a": "1.0.0", "@fine/a": "1.0.0", "p": "1.0.0"}),
        "w/x/pnpm-workspace.yaml": "registry: https://npm.acme.example/\n",
        "w/x/package.json": manifest(dependencies={"@fine/a": "1.0.0", "p": "1.0.0"}),
        "bad/.npmrc": b"\xff",
        "bad/package.json": manifest(dependencies={"p": "1.0.0"}),
        "badw/pnpm-workspace.yaml": "registries: [a]\n",
        "badw/package.json": manifest(dependencies={"p": "1.0.0"}),
    }

    def y(importers="", packages="", version="'9.0'", more=""):
        return f"lockfileVersion: {version}\n{more}importers:\n{importers}\npackages:\n{packages}"

    dep = lambda name, spec, version: f"      '{name}':\n        specifier: '{spec}'\n        version: '{version}'\n"
    importers = (
        "  .:\n    dependencies:\n" + dep("a", "^1.0.0", "1.0.0(peer@1.0.0)") + dep("alias", "npm:real@1", "real@1.0.0")
        + dep("ws", "workspace:*", "link:packages/ws") + dep("out", "link:../out", "link:../out")
        + dep("local", "file:lib", "file:lib") + dep("git", "github:o/r", "https://codeload.github.com/o/r/tar.gz/abc")
        + dep("missing", "^1", "9.9.9") + "      bare:\n        specifier: workspace:*\n"
        + "    devDependencies:\n" + dep("d", "1", "1.0.0") + "    optionalDependencies:\n" + dep("o", "1", "1.0.0")
        + "  packages/ws:\n    dependencies:\n" + dep("a", "^1", "1.0.0(peer@2.0.0)") + dep("inner", "link:../../lib", "link:../../lib")
    )
    entries = (
        "  a@1.0.0(peer@1.0.0):\n    resolution: {integrity: sha512-a}\n  a@1.0.0(peer@2.0.0):\n    resolution: {integrity: sha512-b}\n"
        "  real@1.0.0: {resolution: {integrity: sha512-r}}\n  'local@file:lib':\n    resolution: {directory: lib, type: directory}\n"
        "  'far@file:../far':\n    resolution: {directory: ../far}\n  'tar@file:t.tgz':\n    resolution: {tarball: 'file:t.tgz'}\n"
        "    version: 1.0.0\n  git@https://codeload.github.com/o/r/tar.gz/abc:\n    resolution: {tarball: https://codeload.github.com/o/r/tar.gz/abc}\n"
        "    version: 1.2.3\n  repo@1.0.0:\n    resolution: {repo: https://acme.example/r, commit: abc, type: git}\n"
        "  evil@1.0.0:\n    resolution: {tarball: https://evil.example/e.tgz}\n  fine@1.0.0:\n    resolution: {tarball: https://registry.npmjs.org/fine/-/fine-1.0.0.tgz}\n"
        "  d@1.0.0: {}\n  o@1.0.0:\n  other@1.0.0:\n    name: renamed\n    integrity: sha512-beside\n    resolution: {}\n  nover: {}\n"
    )
    ws = manifest(dependencies={"a": "^1", "inner": "link:../../lib"})
    top = manifest(dependencies={"a": "^1.0.0", "alias": "npm:real@1", "ws": "workspace:*", "out": "link:../out",
                                 "local": "file:lib", "git": "github:o/r", "missing": "^1"}, devDependencies={"d": "1"})
    yield "pnpm-9", {"pnpm-lock.yaml": y(importers, entries), "package.json": top, "packages/ws/package.json": ws}
    yield "pnpm-13", {
        "pnpm-lock.yaml": "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies: {}\npackages:\n  tool@1.0.0: {integrity: x}\n"
        "---\n" + y("  .:\n    dependencies:\n      a: 1.0.0\n      c: 'catalog:'\n      c2: 'catalog:old'\n      c3: 'catalog:gone'\n"
                    "      al: npm:real@1.0.0\n", "  a@1.0.0:\n    integrity: sha512-a\n  c@2.0.0: {}\n  real2@3.0.0: {}\n  real@1.0.0: {}\n",
                    "'13.0'", "catalogs:\n  default:\n    c: {specifier: ^2, version: 2.0.0}\n  old:\n    c2: {specifier: 'npm:real2@^3', version: 3.0.0}\n"),
        "package.json": manifest(dependencies={"a": "1.0.0", "c": "catalog:", "c2": "catalog:old", "c3": "catalog:gone", "al": "npm:real@1.0.0"}),
    }
    yield "pnpm-6", {
        "pnpm-lock.yaml": "lockfileVersion: '6.0'\ndependencies:\n  a:\n    specifier: ^1\n    version: 1.0.0\n"
        "devDependencies:\n  b:\n    specifier: ^1\n    version: /real@1.0.0\npackages:\n  /a@1.0.0:\n    resolution: {integrity: sha512-a}\n"
        "    dev: false\n  /real@1.0.0:\n    resolution: {integrity: sha512-r}\n  registry.acme.example/c@1.0.0:\n"
        "    resolution: {integrity: sha512-c}\n    name: c\n    version: 1.0.0\n",
        "package.json": manifest(dependencies={"a": "^1"}, devDependencies={"b": "npm:real@1"}),
        ".npmrc": "@acme:registry=https://npm.acme.example/\n",
    }
    yield "pnpm-settings", {
        "pnpm-lock.yaml": y("  .: {}\n", "  '@acme/a@1.0.0': {}\n  b@1.0.0: {}\n"),
        ".npmrc": "@acme:registry=https://npm.acme.example/\n",
        "package.json": manifest(dependencies={"@acme/a": "1.0.0", "b": "1.0.0"}),
    }
    bad_locks = {
        "empty": "", "v5": "lockfileVersion: 5.4\n", "v10": "lockfileVersion: '10.0'\n", "nover": "importers: {}\n", "null": "lockfileVersion: '9.0'\npackages:\n",
        "none": y("  .: {}\n", "  a@1.0.0:\n"),
        "broken": "lockfileVersion: '9.0'\npackages: {a: [\n", "packages": "lockfileVersion: '9.0'\npackages: [a]\n",
        "entry": y("  .: {}\n", "  a@1.0.0: 3\n"), "resolution": y("  .: {}\n", "  a@1.0.0: {resolution: [a]}\n"),
        "importers": "lockfileVersion: '9.0'\nimporters: 3\n", "twice": y("  .: {}\n", "  a@1.0.0: {}\n  a@1.0.0: {}\n"),
        "deep": y("  " + "a/" * 101 + "x: {}\n", "  a@1.0.0: {}\n"), "dependencies": y("  .:\n    dependencies: [a]\n"),
    }
    files = {}
    for name, text in bad_locks.items():
        files[f"{name}/pnpm-lock.yaml"] = text
        files[f"{name}/package.json"] = manifest(dependencies={"a": "1.0.0", "b": "^1"})
    yield "pnpm-bad", files
    # Stricter than the Rust version, which this case shows.
    yield "npm-hardened", {
        "a/.npmrc": "scope=@acme\n@acme:registry=https://npm.acme.example/\n",
        "a/package.json": manifest(dependencies={"plain": "1.0.0"}),
        "b/package.json": manifest(dependencies={"file": "file-1.0.0.tgz"}),
        "c/pnpm-workspace.yaml": "catalog:\n  inhouse: git+ssh://git@acme.example/r.git\n",
        "c/package.json": manifest(dependencies={"inhouse": "catalog:"}),
    }


CASES.update(_npm_cases())
# ---- end of npm and pnpm ----


def main(root):
    for case, files in CASES.items():
        for name, text in files.items():
            path = root / case / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text if isinstance(text, bytes) else text.encode())


main(pathlib.Path(sys.argv[1]))
