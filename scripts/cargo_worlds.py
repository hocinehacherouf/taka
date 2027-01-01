"""Made-up Cargo workspaces: an index of crates, a workspace, and a lock file that cargo could have written.

`world(seed)` gives the files and the recorded answers, or None when the draw has no lock file.
"""
import json
import pathlib
import random

IO = "registry+https://github.com/rust-lang/crates.io-index"
GIT = "git+https://example.com/far#0123456789012345678901234567890123456789"
NAMES = ["a", "b", "c", "dd", "e-e", "f_f", "gggg", "h"]
VERSIONS = ["0.2.9", "0.3.0", "0.3.1", "0.3.5", "1.0.0", "1.0.1", "1.1.0", "1.2.0", "1.2.1", "2.0.0", "2.0.1", "2.1.0", "3.0.0-rc.1"]
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def key(version):
    release, _, pre = version.partition("-")
    return (*map(int, release.split(".")), not pre, pre)


def range_of(version):
    major, minor, patch = key(version)[:3]
    return (major,) if major else (0, minor) if minor else (0, 0, patch)


def fits(req, version):
    """`1`, `1.1`, `^1.1`, `=1.1.0`, `>=1, <3` and `*`."""
    have = key(version)
    if "-" in version and "-" not in req:
        return False
    for one in req.split(","):
        one = one.strip()
        number = one.lstrip("^=<>~ ")
        if one == "*":
            continue
        want = key((number + ".0.0" if number.count(".") == 0 else number + ".0" if number.count(".") == 1 else number))
        if one.startswith("="):
            ok = have == want
        elif one.startswith(">="):
            ok = have >= want
        elif one.startswith("<"):
            ok = have < want
        elif number.count(".") == 0 and want[0] == 0:
            ok = have[0] == 0
        else:
            ok = have >= want and range_of(version) == range_of(number + ".0" * (2 - number.count(".")))
        if not ok:
            return False
    return True


def checksum(name, version):
    return "".join(random.Random(f"{name}{version}").choices("0123456789abcdef", k=64))


def url_of(name):
    place = {1: "1", 2: "2", 3: f"3/{name[0]}"}.get(len(name), f"{name[:2]}/{name[2:4]}")
    return f"https://index.crates.io/{place}/{name}"


def draw_index(r):
    """name -> version -> the line of the index. What a crate asks for is further in the list: no cycle."""
    index = {}
    for name in NAMES:
        index[name] = {v: None for v in sorted(r.sample(VERSIONS, r.randint(3, 8)), key=key)}
    for at, name in enumerate(NAMES):
        base = [d for d in NAMES[at + 1:] if r.random() < 0.35]
        for version in index[name]:
            deps = []
            for dep in base if r.random() < 0.75 else [d for d in NAMES[at + 1:] if r.random() < 0.3]:
                target = r.choice([v for v in index[dep]])
                short = target if "-" in target else r.choice([target, target.rsplit(".", 1)[0], target.split(".")[0]])
                one = {"name": dep, "req": r.choice(["^" + short] * 8 + [f"={target}", f">={short}", "*"]), "features": [],
                       "optional": r.random() < 0.25, "default_features": r.random() < 0.8, "target": None, "kind": "normal"}
                if r.random() < 0.08:
                    one["kind"] = "dev"
                    one["optional"] = False
                if r.random() < 0.1:
                    one["name"], one["package"] = "renamed-" + dep, dep
                deps.append(one)
            features = {}
            optional = [d["name"] for d in deps if d["optional"]]
            if r.random() < 0.6:
                features["default"] = r.sample(["std"], r.randint(0, 1))
                features["std"] = [f"dep:{d}" for d in optional if r.random() < 0.5]
                features["std"] += [f"{d['name']}{r.choice(['?', '']) if d['optional'] else ''}/std" for d in deps
                                    if r.random() < 0.3 and d["kind"] == "normal"]
            if r.random() < 0.3:
                features["extra"] = ["std"] if "std" in features else []
            named = {v[4:] for of in features.values() for v in of if v.startswith("dep:")}
            if named and (left := [d for d in optional if d not in named]):
                features["extra"] = features.get("extra", []) + [f"dep:{d}" for d in left]
            line = {"name": name, "vers": version, "deps": deps, "cksum": checksum(name, version), "features": features,
                    "yanked": r.random() < 0.05,
                    "pubtime": "2026-12-29T00:00:00Z" if r.random() < 0.15 else "2026-03-01T00:00:00Z"}
            if r.random() < 0.05:
                line["links"] = r.choice(["z", "y"])
            if r.random() < 0.2:
                line["rust_version"] = r.choice(["1.70", "1.80", "1.90.1"])
            if r.random() < 0.15 and features:
                line["features2"], line["features"], line["v"] = features, {}, 2
            index[name][version] = line
    return index


def features_of(line):
    all_of = {**line["features"], **(line.get("features2") or {})}
    explicit = {v[4:] for of in all_of.values() for v in of if v.startswith("dep:")}
    for dep in line["deps"]:
        if dep["optional"] and dep["name"] not in explicit:
            all_of.setdefault(dep["name"], [f"dep:{dep['name']}"])
    return all_of


def used(line, asked):
    """The dependencies in use, each with the features asked of it. None when a feature is missing."""
    features, next_, on, of = features_of(line), list(asked), set(), {}
    while next_:
        one = next_.pop()
        if one in on or (one == "default" and one not in features):
            continue
        on.add(one)
        if one not in features:
            return None
        for value in features[one]:
            if "/" in value:
                dep, feature = value.split("/")
                if not dep.endswith("?") and dep in features:
                    next_.append(dep)
                of.setdefault(dep.rstrip("?"), set()).add(feature)
            elif value.startswith("dep:"):
                of.setdefault(value[4:], set())
            else:
                next_.append(value)
    return [(d, of.get(d["name"], set()) | set(d["features"])) for d in line["deps"]
            if d["kind"] != "dev" and (not d["optional"] or d["name"] in of)]


def resolve(r, index, members, far):
    """Locks each need: to what is locked and fits, else to one drawn. None when that leads nowhere."""
    locked, asked = {}, {}
    sources = {("member", n): m for n, m in members.items()}
    if far:
        sources[("far", "far")] = far
    for _ in range(40):
        before = (dict(locked), {k: set(v) for k, v in asked.items()})
        edges, todo, asked = {}, [(k, None) for k in sources], {}
        seen = set()
        while todo:
            node, _ = todo.pop()
            if node in sources:
                if node in seen:
                    continue
                needs = [(d, set(d["features"])) for d in sources[node]]
            else:
                needs = used(index[node[0]][node[1]], asked[node])
                if needs is None:
                    return None
            seen.add(node)
            edges[node] = set()
            for dep, features in needs:
                name = dep.get("package", dep["name"])
                if name == "far":
                    edges[node].add(("far", "far"))
                    continue
                if name in members:
                    edges[node].add(("member", name))
                    continue
                fit = sorted((v for (n, _), v in locked.items() if n == name and fits(dep["req"], v)), key=key)
                if not fit:
                    choices = [v for v, line in index[name].items() if fits(dep["req"], v) and (name, range_of(v)) not in locked
                               and features | {"default"} <= set(features_of(line)) | {"default"}]
                    if not choices:
                        return None
                    fit = [r.choice(choices[: max(1, len(choices) - 1)])]
                    locked[(name, range_of(fit[0]))] = fit[0]
                to = (name, fit[0])
                edges[node].add(to)
                new = features | ({"default"} if dep["default_features"] else set())
                if to not in seen or not new <= asked.get(to, set()):
                    asked.setdefault(to, set()).update(new)
                    todo.append((to, None))
        locked = {k: v for k, v in locked.items() if (k[0], v) in seen}
        if before[0] == locked:
            return edges
    return None


def lock_text(edges, versions):
    names = {}
    for node in edges:
        name = node[1] if node[0] in ("member",) else node[0]
        names.setdefault(name, []).append(node)
    shown = lambda node: (node[1], versions["member"]) if node[0] == "member" else ("far", "0.1.0") if node[0] == "far" else node
    text = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n"
    for node in sorted(edges, key=lambda n: (shown(n)[0], key(shown(n)[1]))):
        name, version = shown(node)
        text += f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
        if node[0] == "far":
            text += f'source = "{GIT}"\n'
        elif node[0] != "member":
            text += f'source = "{IO}"\nchecksum = "{checksum(*node)}"\n'
        if edges[node]:
            to = sorted(shown(n) for n in edges[node])
            text += "dependencies = [\n" + "".join(
                f' "{n}",\n' if len(names[n]) == 1 else f' "{n} {v}",\n' for n, v in to) + "]\n"
    return text


def manifest_need(r, dep, shared):
    """A dependency as a manifest line, maybe inherited."""
    name = dep["name"]
    if dep.get("path"):
        return f'{name} = {{ path = "{dep["path"]}" }}\n'
    if dep.get("git"):
        return f'{name} = {{ git = "{dep["git"]}" }}\n'
    package = [f'package = "{dep["package"]}"'] if "package" in dep else []
    features = [f"features = {json.dumps(dep['features'])}"] if dep["features"] else []
    default = ["default-features = false"] if not dep["default_features"] else []
    if r.random() < 0.15 and default == [] and name not in shared:
        shared[name] = "{ " + ", ".join([f'version = "{dep["req"]}"', *package]) + " }"
        return f"{name} = {{ {', '.join(['workspace = true', *features])} }}\n"
    if not package + features + default:
        return f'{name} = "{dep["req"]}"\n'
    return f"{name} = {{ {', '.join([*package, f'version = {json.dumps(dep["req"])}', *features, *default])} }}\n"


def world(seed):
    r = random.Random(seed)
    index = draw_index(r)
    members = {}
    for name in ["app", "lib"][: r.randint(1, 2)]:
        needs = []
        for dep in r.sample(NAMES[:6], r.randint(1, 4)):
            target = r.choice(list(index[dep]))
            short = target if "-" in target else r.choice([target, target, target.rsplit(".", 1)[0], target.split(".")[0]])
            one = {"name": dep, "req": r.choice([short] * 9 + [f"={target}", f">={short}"]), "features": [],
                   "default_features": r.random() < 0.9, "kind": r.choice(["normal"] * 5 + ["dev", "build", "unix"])}
            if r.random() < 0.15:
                one["features"] = ["std"]
            if r.random() < 0.1:
                one["name"], one["package"] = "my_" + dep, dep
            needs.append(one)
        members[name] = needs
    if "lib" in members:
        members["app"].append({"name": "lib", "path": "../lib", "features": [], "kind": "normal"})
    far = None
    if r.random() < 0.3:
        far = [{"name": dep, "req": "*", "features": ["std"] if r.random() < 0.3 else [], "default_features": r.random() < 0.6,
                "kind": "normal"} for dep in r.sample(NAMES[2:], r.randint(1, 2))]
        members["app"].append({"name": "far", "git": "https://example.com/far", "features": [], "kind": "normal"})
    edges = resolve(r, index, members, far)
    if not edges:
        return None
    shared, files = {}, {}
    rust = f'rust-version = "{r.choice(["1.75", "1.85"])}"\n' if r.random() < 0.4 else ""
    for name, needs in members.items():
        text = f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n{rust}'
        for kind, title in {"normal": "dependencies", "dev": "dev-dependencies", "build": "build-dependencies",
                            "unix": "target.'cfg(unix)'.dependencies"}.items():
            lines = "".join(manifest_need(r, d, shared) for d in needs if d["kind"] == kind)
            text += f"\n[{title}]\n{lines}" if lines else ""
        files[f"{name}/Cargo.toml"] = text
    files["Cargo.toml"] = f'[workspace]\nmembers = {json.dumps([*members])}\nresolver = "2"\n'
    if r.random() < 0.2:
        # A line of the workspace that no package uses: what it names may be locked for another package only.
        name = r.choice([n for n in NAMES if n not in shared])
        shared[name] = json.dumps(r.choice(list(index[name])))
    if shared:
        files["Cargo.toml"] += "\n[workspace.dependencies]\n" + "".join(f"{n} = {spec}\n" for n, spec in shared.items())
    files["Cargo.lock"] = lock_text(edges, {"member": "0.1.0"})
    if r.random() < 0.1:
        files["Cargo.lock"] = files["Cargo.lock"].replace("\n", "\r\n")
    if r.random() < 0.4:
        majors = "  - {name: majors, match: {update_type: major}, action: allow}\n"
        held = f"  - {{name: held, match: {{name: {r.choice(NAMES)}}}, action: {r.choice(['review', 'block'])}}}\n"
        files[".taka.yaml"] = r.choice(["extends: [strict]\n", "rules:\n" + majors, "rules:\n" + held, "rules:\n" + majors + held])
    locked = {n for n in edges if n[0] in index}
    accept = [a for name in sorted({n for n, _ in locked}) if r.random() < 0.7 for a in ("--accept", name)]
    return files, answers(r, index, members, edges, locked, far), accept


def answers(r, index, members, edges, locked, far):
    get = lambda url, body: {"method": "GET", "url": url, "status": 200, "body": body}
    found = [get(url_of(name), "".join(json.dumps(line) + "\n" for line in lines.values())) for name, lines in index.items()]
    flaws, exploited = {name: [] for name in index}, []
    for name in index:
        for n in range(r.choice([0, 0, 0, 0, 0, 1, 2])):
            order = list(index[name])
            upto = r.randint(1, len(order))
            id_, cve = f"RUSTSEC-2026-{NAMES.index(name)}{n:03}", f"CVE-2026-{NAMES.index(name)}{n:03}"
            flaws[name].append({"id": id_, "aliases": [cve], "summary": "a flaw", "affected": [
                {"package": {"ecosystem": "crates.io", "name": name}, "versions": order[:upto]}]})
            if r.random() < 0.3:
                exploited.append({"cveID": cve})
    for name, all_of in flaws.items():
        found += [get(f"https://api.osv.dev/v1/vulns/{one['id']}", json.dumps(one)) for one in all_of]
        found.append({"method": "POST", "url": "https://api.osv.dev/v1/query", "status": 200,
                      "body_contains": f'"{name}"', "body": json.dumps({"vulns": all_of} if all_of else {})})
    found.append(get(KEV, json.dumps({"vulnerabilities": exploited})))
    # One answer for each transitive package, by name then version as text. What a local package names is direct.
    direct = {to for node, tos in edges.items() if node[0] == "member" for to in tos}
    batch = [[{"id": one["id"]} for one in flaws[name] if version in one["affected"][0]["versions"]]
             for name, version in sorted(locked - direct)]
    found.append({"method": "POST", "url": "https://api.osv.dev/v1/querybatch", "status": 200,
                  "body": json.dumps({"results": [{"vulns": ids} if ids else {} for ids in batch]})})
    return found


def golden(fixtures: pathlib.Path):
    """The lock files that cargo wrote, with what the index said of their crates."""
    http = fixtures / "http/cargo"
    index = json.loads((http / "index.json").read_text())
    for one in index:
        if "body_file" in one:
            one["body"] = (http / one.pop("body_file")).read_text()
    index = [one for one in index if "querybatch" not in one["url"] and one["url"] != "https://api.osv.dev/v1/query"]
    index.append({"method": "POST", "url": "https://api.osv.dev/v1/query", "status": 200, "body": "{}"})
    for case in sorted((fixtures / "relock").iterdir()) + sorted((fixtures / "referee").iterdir()):
        before = case / "before" if (case / "before").is_dir() else case
        files = {str(p.relative_to(before)): p.read_text() for p in before.rglob("*") if p.is_file()}
        if "Cargo.toml" not in files:
            continue
        name = (case / "case.txt").read_text().split()[0] if (case / "case.txt").exists() else ""
        # No answer on the transitive packages: an unknown in both versions.
        yield f"golden-{case.name}", files, index, ["--accept", name] if name else []
