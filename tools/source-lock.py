"""Recompute the built-in scenario digests after an edit.

Writes model-plan.json's scope_sha256 (the SHA-256 of scope.json) and
scenarios/source-lock.json (the SHA-256 of scope.json, model-plan.json,
controller-catalog.json, cloud-scope.json, every definitions/*.yaml and the posture check
catalog checks/*.yaml and its framework mappings checks/mappings/*.yaml). Run from the repository root:

    python -I tools/source-lock.py
"""
import hashlib, json, os, re

scenarios = "scenarios"
policy = os.path.join(scenarios, "policy")


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


scope_sha = sha(os.path.join(policy, "scope.json"))
mp_path = os.path.join(policy, "model-plan.json")
text = open(mp_path, encoding="utf-8").read()
text = re.sub(r'"scope_sha256": "[0-9a-f]*"', '"scope_sha256": "%s"' % scope_sha, text, count=1)
open(mp_path, "w", encoding="utf-8", newline="\n").write(text)

files = {
    "scope.json": scope_sha,
    "model-plan.json": sha(mp_path),
    "controller-catalog.json": sha(os.path.join(policy, "controller-catalog.json")),
    "cloud-scope.json": sha(os.path.join(policy, "cloud-scope.json")),
}
ddir = os.path.join(scenarios, "definitions")
for name in sorted(os.listdir(ddir)):
    if name.endswith(".yaml"):
        files["definitions/" + name] = sha(os.path.join(ddir, name))
cdir = os.path.join(scenarios, "checks")
for name in sorted(os.listdir(cdir)):
    if name.endswith(".yaml"):
        files["checks/" + name] = sha(os.path.join(cdir, name))
mdir = os.path.join(cdir, "mappings")
for name in sorted(os.listdir(mdir)):
    if name.endswith(".yaml"):
        files["checks/mappings/" + name] = sha(os.path.join(mdir, name))
lock = {"format": "kubeseek.builtin-source-lock.v1", "files": files}
with open(os.path.join(scenarios, "source-lock.json"), "w", encoding="utf-8", newline="\n") as f:
    f.write(json.dumps(lock, indent=2, ensure_ascii=False) + "\n")
print(len(files), "files pinned")
