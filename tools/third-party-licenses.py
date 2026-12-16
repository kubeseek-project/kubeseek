"""Write the THIRD_PARTY_LICENSES.txt files packed into the release archives.

For each file below: the Go modules linked into its binaries for every
GOOS/GOARCH the release builds (.goreleaser.yaml), less the standard library
and KubeSeek's own modules, each followed by its license files from the module
cache (LICENSE first, then the other LICENSE* files). Run from the repository
root after a dependency change, with the modules downloaded (go mod download):

    python -I tools/third-party-licenses.py
"""
import os, subprocess

FILES = [
    ("cli/THIRD_PARTY_LICENSES.txt", "cli", ["./cmd/kubeseek"],
     "Third-party Go modules built into the kubeseek CLI, with their licenses.\n"
     "The engine, collector and recommendation tools link a subset of them."),
    ("server/THIRD_PARTY_LICENSES.txt", "server", ["./cmd/kubeseek-server", "./cmd/kubeseek-runner"],
     "Third-party Go modules built into kubeseek-server and kubeseek-runner, with their licenses."),
    ("mcp/THIRD_PARTY_LICENSES.txt", "mcp", ["./cmd/kubeseek-mcp"],
     "Third-party Go modules built into kubeseek-mcp, with their licenses."),
]
PLATFORMS = [(o, a) for o in ("linux", "darwin", "windows") for a in ("amd64", "arm64")]
env = dict(os.environ, CGO_ENABLED="0", GOFLAGS="")
cache = subprocess.run(["go", "env", "GOMODCACHE"], capture_output=True, env=env, check=True).stdout.decode().strip()


def esc(path):
    return "".join("!" + c.lower() if c.isupper() else c for c in path)


def modules(moddir, pkgs):
    mods = set()
    for goos, arch in PLATFORMS:
        for p in pkgs:
            r = subprocess.run(["go", "-C", moddir, "list", "-deps", "-f",
                                "{{with .Module}}{{.Path}} {{.Version}}{{end}}", p],
                               capture_output=True, env=dict(env, GOOS=goos, GOARCH=arch), check=True)
            for line in r.stdout.decode().splitlines():
                if line and not line.startswith("github.com/kubeseek-project/") and " v" in line:
                    mods.add(tuple(line.split(" ")))
    return sorted(mods)


bar = "=" * 64
for out, moddir, pkgs, title in FILES:
    parts = [title, "Regenerate after a dependency change: python -I tools/third-party-licenses.py", ""]
    mods = modules(moddir, pkgs)
    for path, ver in mods:
        d = os.path.join(cache, esc(path) + "@" + ver)
        names = sorted((n for n in os.listdir(d) if n.upper().startswith(("LICENSE", "LICENCE", "COPYING"))),
                       key=lambda n: (n.upper() not in ("LICENSE", "LICENSE.TXT", "LICENSE.MD"), n))
        if not names:
            raise SystemExit(f"no license file in {d}")
        parts += [bar, f"{path} {ver}", bar, ""]
        for n in names:
            text = open(os.path.join(d, n), "rb").read().decode("utf-8").replace("\r\n", "\n").rstrip("\n")
            if len(names) > 1:
                parts += [f"--- {n} ---", ""]
            parts += [text, ""]
    with open(out, "wb") as f:
        f.write(("\n".join(parts).rstrip("\n") + "\n").encode("utf-8"))
    print(f"{out}: {len(mods)} modules")
