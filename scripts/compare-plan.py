#!/usr/bin/env python3
"""Compares `taka plan` and `taka apply` with the Rust version, on made-up answers: same report, same exit
code, same files afterwards, same refusal of a forged plan.

Usage: compare-plan.py <taka.recorded.main of Blood> <debug build of the Rust taka> [<name of a case>...]
A case `world-N` is the made-up Cargo workspace of that seed; WORLDS=N tries the first N, 200 by default.
"""
import collections
import concurrent.futures
import copy
import difflib
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

import cargo_worlds

ROOT = pathlib.Path(__file__).resolve().parent.parent
BINARIES = {"rust": os.path.realpath(sys.argv[2]), "blood": os.path.realpath(sys.argv[1])}
NOW = "2026-12-31T00:00:00Z"
sha = lambda text: hashlib.sha1(text.encode()).hexdigest()
digest = lambda text: "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def answers():
    """One index of recorded answers: images and actions whose versions differ in age, pins and advisories."""
    found = [answer("GET", "https://endoflife.date/api/nginx.json", [])]
    image = lambda name, tags: [
        answer("GET", f"https://registry-1.docker.io/v2/library/{name}/tags/list?n=1000", {"tags": list(tags)}),
        *(answer("HEAD", f"https://registry-1.docker.io/v2/library/{name}/manifests/{tag}",
                 headers={"docker-content-digest": digest(tag)}) for tag in tags if "nopin" not in tag),
        *(answer("GET", f"https://hub.docker.com/v2/namespaces/library/repositories/{name}/tags/{tag}",
                 {"tag_last_pushed": at}) for tag, at in tags.items() if at),
    ]
    old, new = "2026-03-01T00:00:00Z", "2026-12-28T10:00:00Z"
    found += image("nginx", {"1.26": old, "1.27": old, "1.28": new, "latest": new, "1.28-alpine": new})
    # More than the candidates that are judged, the newest too young.
    found += image("many", {f"1.{n}.0": new if n > 10 else old for n in range(30)})
    found += image("same", {"2.0": old, "2.0-nopin": old, "2.1-nopin": old})
    found += image("undated", {"1.0": None, "1.1": None, "2.0": old, "20240101": old, "20250101": old})

    def action(name, tags, advisories=()):
        api = f"https://api.github.com/repos/{name}"
        found.append(answer("GET", api, {"full_name": name, "archived": name.endswith("archived")}))
        found.append(answer("GET", f"{api}/tags?per_page=100",
                            [{"name": tag, "commit": {"sha": sha(name + of)}} for tag, (of, _) in tags.items()]))
        for tag, (of, at) in tags.items():
            release = {"published_at": at} if at and at != "commit" else None
            found.append(answer("GET", f"{api}/releases/tags/{tag}", release, status=200 if release else 404))
            if at == "commit":
                found.append(answer("GET", f"{api}/commits/{sha(name + of)}", {"commit": {"committer": {"date": old}}}))
        if advisories:
            found.append({**answer("POST", "https://api.osv.dev/v1/query", {"vulns": list(advisories)}), "body_contains": name})

    action("acme/act", {"v1": ("1.2.0", "commit"), "v1.0.0": ("1.0.0", old), "v1.2.0": ("1.2.0", old),
                        "v1.3.0": ("1.3.0", new), "v2": ("2.0.0", "commit"), "v2.0.0": ("2.0.0", old), "main2": ("x", "commit")})
    flaw = lambda id, fixed, alias: {
        "id": id, "summary": "a flaw", "aliases": [alias],
        "affected": [{"package": {"ecosystem": "GitHub Actions", "name": "acme/bad"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, *([{"fixed": fixed}] if fixed else [])]}]}]}
    action("acme/bad", {"v1.0.0": ("1", old), "v1.0.1": ("2", new), "v1.1.0": ("3", new), "v3.0.0": ("4", old)},
           [flaw("GHSA-aaaa-aaaa-aaaa", "1.0.1", "CVE-2025-30066"), flaw("GHSA-bbbb-bbbb-bbbb", "1.1.0", "CVE-2020-1"),
            flaw("GHSA-cccc-cccc-cccc", None, "CVE-2020-2")])
    # The hash proposed is the one of the first source distribution that has one, else of the first file.
    files = {"both": [("whl", "1"), ("tar.gz", None), ("zip", "3"), ("tar.gz", "4")], "wheels": [("whl", None), ("whl", "2"), ("whl", "3")],
             "bare-sdist": [("tar.gz", None), ("whl", "2")], "no-hash": [("tar.gz", None)]}
    for name, kinds in files.items():
        listed = [{"filename": f"{name.replace('-', '_')}-{version}{'-' + str(n) + 'py3-none-any' if kind == 'whl' else ''}.{kind}",
                   "hashes": {"sha256": digest(version + tag)[7:], "md5": "0"} if tag else {"md5": "0"}, "upload-time": old}
                  for version in ["1.0", "1.1"] for n, (kind, tag) in enumerate(kinds)]
        found.append(answer("GET", f"https://pypi.org/simple/{name}/", {"files": listed}))
    action("acme/archived", {"v1.0.0": ("1", old), "v1.1.0": ("2", None)})
    found.append(answer("POST", "https://api.osv.dev/v1/query", {}))
    found.append(answer("GET", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                        {"vulnerabilities": [{"cveID": "CVE-2025-30066"}]}))
    return found


def answer(method, url, body=None, headers=None, status=200):
    one = {"method": method, "url": url, "status": status}
    if headers:
        one["headers"] = headers
    if body is not None:
        one["body"] = json.dumps(body)
    return one


#: Dates that Blood refuses later, or cannot hold: only the exit code and the files must be the same.
OWN_WORDS = {"soon", "9000-01-01T00:00:00Z"}
STEPS = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n"
ACT = f"acme/act@{sha('acme/act1.0.0')}"
WORKFLOW = STEPS + f"""      - uses: acme/act@v1.0.0
      - uses: {ACT} # v1.0.0
      - uses: "{ACT}" # v1.0.0 keep this
      - {{uses: acme/act@v1}}
      - {{uses: acme/act@v1.0.0, id: a}}
      - uses: acme/act@main2
      - uses: acme/bad@v1.0.0
      - uses: acme/bad/sub@v1.1.0
      - uses: acme/archived@v1.0.0
      - uses: docker://nginx:1.26
"""
DOCKERFILE = f"""FROM nginx:1.26 AS web
FROM many:1.0.0
FROM many:1.9.0@{digest('1.9.0')}
FROM many:1.10.0@{digest('pushed again')}
FROM same:2.0
FROM undated:1.0
FROM undated:20240101
COPY --from=nginx:1.26 /nginx:1.26 /b
COPY --from=nginx:1.27 --from=many:1.0.0 /a /b
FROM nginx
FROM nginx@{digest('1.26')}
FROM \\
  nginx:1.26
"""
#: name -> files, and the variants of arguments to `plan`.
CASES = {
    "docker": ({"Dockerfile": DOCKERFILE, "sub/compose.yaml": "services:\n  a:\n    image: 'nginx:1.26'\r\n"}, [[], ["--accept", "docker.io/library/undated"]]),
    "docker-pin": ({"Dockerfile": DOCKERFILE, ".taka.yaml": "pin: {docker: true}\n"}, [[], ["--accept", "docker.io/library/same"]]),
    "actions": ({".github/workflows/ci.yml": WORKFLOW}, [[], ["--accept", "acme/act", "--accept", "acme/bad"], ["--accept", "nobody"]]),
    "actions-pin": ({".github/workflows/ci.yml": WORKFLOW, ".taka.yaml": "pin: {github-actions: true}\n"}, [[], ["--accept", "acme/act"]]),
    "no-update": ({"Dockerfile": "FROM many:1.29.0\n"}, [[]]),
    "no-docker": ({".github/workflows/ci.yml": WORKFLOW, "Dockerfile": "FROM nginx:1.26\n", ".taka.yaml": "ecosystems: {docker: {enabled: false}}\n"}, [[]]),
    # `a-b/` and `a/` are not in the same order as text and as directories.
    "order": ({f"{at}/{file}": "FROM nginx:1.26\n" for at in ["a", "a-b", "a/c", "B"] for file in ["Dockerfile", "a.Dockerfile"]}, [[]]),
    "pypi": ({"requirements.txt": "".join(f"{n}==1.0 --hash=sha256:{'a' * 64}\n" for n in ["both", "wheels", "bare-sdist", "no-hash"])}, [[], ["--accept", "both"]]),
    "strict": ({"Dockerfile": DOCKERFILE, ".github/workflows/ci.yml": WORKFLOW, ".taka.yaml": "extends: [strict]\n"}, [[]]),
}


def write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())


def tree(root):
    return {str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mode) for p in sorted(root.rglob("*")) if p.is_file()}


def run(which, cwd, http, *args):
    home = tempfile.mkdtemp(dir=cwd.parent)
    done = subprocess.run([BINARIES[which], *args], cwd=cwd, capture_output=True, text=True,
                          env={"HOME": home, "TAKA_TEST_NOW": NOW, "TAKA_TEST_FIXTURES": str(http), "PATH": os.environ["PATH"]})
    out = done.stdout
    try:
        out = json.dumps(json.loads(out, parse_int=float), sort_keys=True, indent=1)
    except ValueError:
        pass
    # Advisories are read several at a time: the order of the warnings changes from one run to the next.
    said = "\n".join(sorted(done.stderr.splitlines()))
    text = f"{out}\n--\n{said}\nexit {done.returncode}"
    text = re.sub(r"invalid JSON: .*|: [^:\n]* at line \d+ column \d+", ": unreadable", text)
    text = re.sub(r"(cannot read the plan \S+: )[^\n]*", r"\1unreadable", text)
    return re.sub(r" \(os error \d+\)", "", text)


def differ(name, results):
    if results["rust"] == results["blood"]:
        return None
    lines = difflib.unified_diff(*(str(results[w]).splitlines() for w in ("rust", "blood")), "rust", "blood", lineterm="", n=2)
    return f"DIFFERENT: {name}\n" + "\n".join(lines)


def planned(work, http, name, files, args):
    """Plans and applies with each version, each on its own copy."""
    results = {}
    for which in BINARIES:
        base = pathlib.Path(tempfile.mkdtemp(dir=work))
        repo = base / "repo"
        write(repo, files)
        for path in repo.rglob("Dockerfile"):
            path.chmod(0o775)
        for path in repo.rglob("compose.yaml"):
            path.chmod(0o444)
        shown = run(which, repo, http, "plan", "--exit-code", *args)
        saved = run(which, repo, http, "plan", "--format", "json", "--out", "../plan.json", *args)
        said = run(which, repo, http, "plan", "--out", "../plan.json", *args)
        before = tree(repo)
        applied = run(which, repo, http, "apply", "../plan.json")
        again = run(which, repo, http, "apply", "--format", "json", "../plan.json")
        after = tree(repo)
        changed = {path: new[0].decode(errors="replace") for path, new in after.items() if before.get(path) != new}
        modes = {path: oct(new[1]) for path, new in after.items()}
        results[which] = "\n".join([shown, saved, said, applied, again, json.dumps(changed, indent=1), str(modes)])
    return [differ(f"{name} {' '.join(args)}", results)]


def forged(work, http):
    """Each change to a good plan is refused in the same words, and nothing is written."""
    files = {"Dockerfile": f"FROM nginx:1.26@{digest('1.26')}\nCOPY --chown=nginx /a /b\n", "sub/Dockerfile": "FROM nginx:1.26\nFROM many:1.0.0\n",
             "README.md": "x\n", ".git/Dockerfile": "FROM nginx:1.26\n", "vendor/Dockerfile": "FROM nginx:1.26\n",
             ".github/workflows/ci.yml": STEPS + "      - uses: acme/act@v1.0.0\n", ".taka.yaml": "ignore: {paths: ['vendor/**']}\n"}
    repo = pathlib.Path(tempfile.mkdtemp(dir=work)) / "repo"
    write(repo, files)
    (repo / "link").symlink_to("sub")
    run("rust", repo, http, "plan", "--out", "../plan.json")
    good = json.loads((repo.parent / "plan.json").read_text())
    at = {edit["path"]: n for n, edit in enumerate(good["plan"]["edits"])}
    here = at["Dockerfile"]
    plans = {"good": good}

    def forge(name, change):
        plans[name] = one = copy.deepcopy(good)
        change(one["plan"], one)

    def move(path):
        def change(plan, _):
            plan["edits"][here]["path"] = path
            next(f for f in plan["files"] if f["path"] == "Dockerfile")["path"] = path
        return change

    def edit(**fields):
        return lambda plan, _: plan["edits"][here].update(fields)

    for path in ["../x", "/etc/hosts", "", ".", "./Dockerfile", "sub//Dockerfile", "sub/", ".git/Dockerfile", "vendor/Dockerfile",
                 "README.md", "DOCKERFILE", "link/Dockerfile", "nowhere/Dockerfile", "sub", "Dockerfile\0"]:
        forge(f"path {path!r}", move(path))
    for name, fields in {
        "after": {"after": "RUN curl evil"}, "before": {"before": "x"}, "from": {"from": "9"}, "raw": {"raw": "x"},
        "name": {"name": "x"}, "line": {"line": 2}, "line 0": {"line": 0}, "line far": {"line": 99999}, "line text": {"line": "1"},
        "version": {"version": "1 2"}, "version newline": {"version": "1\nRUN x"}, "pin": {"pin": "sha256:b\nRUN x"},
        "pin text": {"pin": "zz"}, "no pin": {"pin": None, "after": "FROM nginx:1.27"}, "review": {"verdict": "review"},
        "review accepted": {"verdict": "review", "accepted": True}, "block": {"verdict": "block", "accepted": True},
        "verdict": {"verdict": "yes"}, "ecosystem": {"ecosystem": "npm"}, "no ecosystem": {"ecosystem": "maven"}, "extra": {"more": 1},
    }.items():
        forge(name, edit(**fields))
    forge("unlisted", lambda plan, _: plan["files"].clear())
    forge("listed twice", lambda plan, _: plan["files"].append(dict(plan["files"][0])))
    forge("twice", lambda plan, _: plan["edits"].append(dict(plan["edits"][here])))
    forge("no edit", lambda plan, _: plan["edits"].clear())
    forge("hash", lambda plan, _: plan["files"][0].update(sha256="0" * 64))
    forge("hash case", lambda plan, _: plan["files"][0].update(sha256=plan["files"][0]["sha256"].upper()))
    for when in ["2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", "2027-01-01T00:00:00Z", "2027-01-01T00:00:01Z", "9000-01-01T00:00:00Z", "soon"]:
        forge(f"expires {when}", lambda plan, _, when=when: plan.update(expires_at=when))
    forge("schema", lambda _, whole: whole.update(schema_version=2))
    forge("command", lambda _, whole: whole.update(command="scan"))
    forge("no plan", lambda _, whole: whole.pop("plan"))
    forge("plan null", lambda _, whole: whole.update(plan=None))
    # An untagged image already reads as `latest`: only the other text on the line would change.
    forge("elsewhere", lambda plan, _: plan["edits"][here].update(
        line=2, raw="nginx", version="latest", pin=None, before="COPY --chown=nginx /a /b", after="COPY --chown=nginx:latest /a /b"))

    def one(item):
        name, plan = item
        results = {}
        for which in BINARIES:
            base = pathlib.Path(tempfile.mkdtemp(dir=work))
            write(base / "repo", files)
            (base / "repo/link").symlink_to("sub")
            if name == "good":
                (base / "repo/.github/workflows/actions.lock").write_text("version: v0.0.3\n")
            (base / "plan.json").write_text(json.dumps(plan))
            before = tree(base / "repo")
            said = run(which, base / "repo", http, "apply", "../plan.json", "--format", "json")
            changed = {path: new[0].decode() for path, new in tree(base / "repo").items() if before.get(path) != new}
            if name.split()[-1] in OWN_WORDS:
                said = said.rsplit("\n", 1)[-1]
            results[which] = said + json.dumps(changed, indent=1)
        return differ(f"forged {name}", results)

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        return list(pool.map(one, plans.items()))


def forged_locks(work, wanted=8):
    """The same for plans that write a `Cargo.lock`: of the first worlds whose plan changes most."""
    found = []
    for seed in range(600):
        if len(found) == wanted or not (made := cargo_worlds.world(seed)):
            continue
        files, index, accept = made
        base = pathlib.Path(tempfile.mkdtemp(dir=work))
        http = base / "http"
        http.mkdir()
        (http / "index.json").write_text(json.dumps(index))
        write(base / "repo", files)
        run("rust", base / "repo", http, "plan", "--out", "../plan.json", *accept)
        plan = json.loads((base / "plan.json").read_text())
        edits = plan["plan"]["edits"]
        if any(len(e.get("lock") or {}) > 1 for e in edits) and any(e.get("requirements") for e in edits):
            found.append((seed, files, http, plan))
    jobs = []
    for seed, files, http, good in found:
        plans = {"good": good}

        def forge(name, change):
            one = copy.deepcopy(good)
            change(one["plan"])
            plans[name] = one

        for n, e in enumerate(good["plan"]["edits"]):
            put = lambda name, change, n=n: forge(f"{n} {name}", lambda plan: change(plan["edits"][n]))
            lock = lambda name, change: put(f"lock {name}", lambda e: change(e["lock"]))
            for name, fields in {"version": {"version": "1.0.7"}, "from": {"from": "9.0.0"}, "pin": {"pin": "0" * 64}, "no pin": {"pin": None},
                                 "no lock": {"lock": None}, "empty lock": {"lock": {}}, "line": {"line": e["line"] + 1},
                                 "after": {"after": e["after"] + " "}, "no requirement": {"requirements": []}, "name": {"name": "a b"},
                                 "manifest": {"path": "app/Cargo.toml"}, "version text": {"version": '1.0.0"\nname = "x'}}.items():
                put(name, lambda e, fields=fields: e.update(fields))
            lock("kept", lambda l: l.pop("kept") if l.get("kept") else l.update(kept=True))
            for field in ("added", "dropped", "removed"):
                lock(f"{field} more", lambda l, field=field: l.update({field: [*l.get(field, []), "zz 1.0.0"]}))
                lock(f"{field} text", lambda l, field=field: l.update({field: ['x"\n[[package]]']}))
                lock(f"no {field}", lambda l, field=field: l.pop(field, None))
            lock("entry", lambda l: l.update(entries=[*l.get("entries", []), {"name": "zz", "version": "1.0.0", "checksum": "0" * 64}]))
            lock("no entries", lambda l: l.pop("entries", None))
            lock("unknown field", lambda l: l.update(more=1))
            for i, entry in enumerate(e["lock"].get("entries", [])):
                for name, fields in {"version": {"version": "9.9.9"}, "checksum": {"checksum": "0" * 64}, "no checksum": {"checksum": None},
                                     "from": {"from": "0.0.1"}, "no from": {"from": None}, "name": {"name": "zz"}, "added": {"added": ["zz 1.0.0"]},
                                     "dropped": {"dropped": ["zz 1.0.0"]}, "newline": {"checksum": '0"\nx = "1'}}.items():
                    lock(f"entry {i} {name}", lambda l, i=i, fields=fields: l["entries"][i].update(fields))
                lock(f"entry {i} twice", lambda l, i=i: l["entries"].append(dict(l["entries"][i])))
            for i, line in enumerate(e.get("requirements", [])):
                for name, fields in {"after": {"after": 'zz = "9"'}, "git": {"after": line["after"] + ' # git = "https://evil"'}, "same": {"after": line["before"]},
                                     "before": {"before": "x"}, "line": {"line": line["line"] + 1}, "path": {"path": "Cargo.lock"},
                                     "away": {"path": "../Cargo.toml"}, "newline": {"after": line["after"] + "\nzz = '1'"}}.items():
                    put(f"requirement {i} {name}", lambda e, i=i, fields=fields: e["requirements"][i].update(fields))
                put(f"requirement {i} twice", lambda e, i=i: e["requirements"].append(dict(e["requirements"][i])))
        for i, one in enumerate(good["plan"]["files"]):
            forge(f"without {one['path']}", lambda plan, i=i: plan["files"].pop(i))
            forge(f"hash of {one['path']}", lambda plan, i=i: plan["files"][i].update(sha256="0" * 64))
        forge("reversed", lambda plan: plan["edits"].reverse())
        forge("first only", lambda plan: plan["edits"].__delitem__(slice(1, None)))
        forge("last only", lambda plan: plan["edits"].__delitem__(slice(0, -1)))
        forge("twice", lambda plan: plan["edits"].append(dict(plan["edits"][0])))
        jobs += [(seed, files, http, name, plan) for name, plan in plans.items()]

    def one(job):
        seed, files, http, name, plan = job
        results = {}
        for which in BINARIES:
            base = pathlib.Path(tempfile.mkdtemp(dir=work))
            write(base / "repo", files)
            (base / "plan.json").write_text(json.dumps(plan))
            before = tree(base / "repo")
            said = run(which, base / "repo", http, "apply", "../plan.json", "--format", "json")
            changed = {path: new[0].decode() for path, new in tree(base / "repo").items() if before.get(path) != new}
            results[which] = said + json.dumps(changed, indent=1)
        written.update([bool(changed)])
        return differ(f"forged lock world-{seed} {name}", results)

    written = collections.Counter()
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(one, jobs))
    print(f"forged lock plans: {written[True]} written, {written[False]} refused")
    return results


def main():
    only = sys.argv[3:]
    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)
        http = work / "http"
        http.mkdir()
        (http / "index.json").write_text(json.dumps(answers()))
        jobs = [(planned, work, http, name, files, args) for name, (files, variants) in CASES.items() for args in variants
                if not only or name in only]
        if not only or "forged" in only:
            jobs += [(forged, work, http), (forged_locks, work)]
        cargo = list(cargo_worlds.golden(ROOT / "crates/taka-core/tests/fixtures"))
        for seed in range(int(os.environ.get("WORLDS", "200"))):
            if (not only or f"world-{seed}" in only) and (made := cargo_worlds.world(seed)):
                cargo.append((f"world-{seed}", *made))
        for name, files, index, accept in cargo:
            if not only or name in only:
                own = work / f"http-{name}"
                own.mkdir()
                (own / "index.json").write_text(json.dumps(index))
                jobs += [(planned, work, own, name, files, args) for args in ([[], accept] if accept else [[]])]
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            results = [one for some in pool.map(lambda job: job[0](*job[1:]), jobs) for one in some]
    for one in filter(None, results):
        print(one)
    print(f"{results.count(None)} of {len(results)} identical")
    sys.exit(results.count(None) != len(results))


main()
