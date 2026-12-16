"""Write the licenses of the npm packages the dashboard ships with.

Reads dashboard/frontend/package-lock.json and, for every package that is
not a development dependency, its license files from node_modules (so run it
after npm ci). Writes dashboard/frontend/dist/THIRD_PARTY_LICENSES.txt, which
the release packs next to the dashboard's files; run it after npm run build,
which empties dist/.

    python3 tools/dashboard-licenses.py
"""
import json, os, sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
front = os.path.join(root, "dashboard", "frontend")
lock = json.load(open(os.path.join(front, "package-lock.json"), encoding="utf-8"))
out = os.path.join(front, "dist", "THIRD_PARTY_LICENSES.txt")
if not os.path.isdir(os.path.dirname(out)):
    sys.exit("dashboard/frontend/dist is missing: run npm run build first")

bar = "=" * 64
parts = ["Third-party npm packages built into the KubeSeek dashboard, with their licenses.",
         "Regenerate with: python3 tools/dashboard-licenses.py (after npm ci and npm run build)", ""]
count = 0
for key, pkg in sorted(lock["packages"].items()):
    if not key or pkg.get("dev") or pkg.get("devOptional") or pkg.get("link"):
        continue
    d = os.path.join(front, *key.split("/"))
    if not os.path.isdir(d):
        if pkg.get("optional"):
            continue  # an optional package not installed on this platform
        sys.exit(f"{key} is not installed: run npm ci first")
    name = key.rsplit("node_modules/", 1)[1]
    names = sorted((n for n in os.listdir(d) if n.upper().startswith(("LICENSE", "LICENCE", "COPYING"))
                    and os.path.isfile(os.path.join(d, n))),
                   key=lambda n: (n.upper().split(".")[0] not in ("LICENSE", "LICENCE"), n))
    parts += [bar, f"{name} {pkg.get('version', '')} ({pkg.get('license', 'license not stated')})", bar, ""]
    if not names:
        meta = json.load(open(os.path.join(d, "package.json"), encoding="utf-8"))
        author = meta.get("author")
        if isinstance(author, dict):
            author = author.get("name")
        parts += [f"The package ships no license file. License: {meta.get('license', pkg.get('license', 'not stated'))}"
                  + (f", author: {author}" if author else "") + ".", ""]
        print(f"warning: {name}: no license file", file=sys.stderr)
    for n in names:
        text = open(os.path.join(d, n), "rb").read().decode("utf-8", "replace").replace("\r\n", "\n").rstrip("\n")
        if len(names) > 1:
            parts += [f"--- {n} ---", ""]
        parts += [text, ""]
    count += 1
with open(out, "wb") as f:
    f.write(("\n".join(parts).rstrip("\n") + "\n").encode("utf-8"))
print(f"{os.path.relpath(out, root)}: {count} packages")
