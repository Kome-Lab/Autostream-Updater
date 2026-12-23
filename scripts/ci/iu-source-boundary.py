#!/usr/bin/env python3
"""Verify the complete reviewed IU delta without weakening historical guards."""
import hashlib
import json
import pathlib
import subprocess
import sys

BASELINE = "cdc106ab795623e41e2fe42a73c598c782e5c8de"
MANIFEST = "scripts/ci/iu-source-patches.json"


def git(*args):
    return subprocess.check_output(["git", *args]).decode("utf-8")


def canonical(data):
    return data.replace(b"\r\n", b"\n")


def digest(data):
    return hashlib.sha256(canonical(data)).hexdigest()


# Only this reviewed signed base update and its exact scoped child are allowed.
PR_BASE_BEFORE_STPORT = "e92096ed4a4edce2ec05ce7b7cadad39a44f1e61"
PR_BASE_WITH_STPORT = "4af0d50f35a95cf3e335ef4f51da608e1e242f6f"
IU_FIXED_TOPIC_BEFORE_UPDATE = "8efd9b2ee156583d27364765ac39398587cfe0db"
IU_FIXED_SIGNED_UPDATE = "c7b51146595719e632d5cea6b27f02002d2ed3f1"
IU_FIXED_UPDATE_TREE = "9acfcdde6eb2d3cb42a88e510386e535d57abbbb"
GUARD_CHILD_PATHS = (
    "scripts/ci/iu-source-boundary.py",
    "scripts/ci/test_iu_merge_boundary.py",
    MANIFEST,
)
STPORT_BLOBS = {
    "scripts/ci/test_verify_go_test_evidence.py": (
        "602b5f33164842938c0a20428824d35a97ddecca",
        "186f168e13eff5c187e6a6048f64d662f760b8a5",
    ),
    "scripts/ci/verify-go-test-evidence.py": (
        "46c6aa9dc028b16beced1c19e2e4fbc4e1ce1feb",
        "99309771605d0a339378f32756fb5e2b10d3845f",
    ),
}


def _modified_stport(compare, left, right):
    delta = compare("diff", "--name-status", "--no-renames", left, right, "--").splitlines()
    assert sorted(delta) == sorted("M\t" + path for path in STPORT_BLOBS), "ST-PORT delta is not exactly two modified files"


def _exact_blob(compare, ref, path, sha):
    line = compare("ls-tree", "--full-tree", ref, "--", path).strip()
    assert line == f"100644 blob {sha}\t{path}", "ST-PORT raw blob or mode changed"


def verify_reviewed_merge(compare):
    # The signed update U is fixed; its sole permitted child C may be tested
    # directly or as a normal two-parent PR/final merge against the exact base.
    # This is not a general ancestor or equal-tree exception.
    checkout = compare("rev-list", "--parents", "-n", "1", "HEAD").split()
    assert len(checkout) in (2, 3), "unexpected checkout ancestry"
    if len(checkout) == 2:
        assert checkout[1] == IU_FIXED_SIGNED_UPDATE, "unexpected direct candidate parent"
        topic = checkout[0]
    else:
        assert checkout[1] == PR_BASE_WITH_STPORT, "unexpected merge base parent"
        topic = checkout[2]
    assert compare("rev-list", "--parents", "-n", "1", topic).split() == [
        topic, IU_FIXED_SIGNED_UPDATE
    ], "unexpected candidate parent"
    assert compare("rev-list", "--parents", "-n", "1", IU_FIXED_SIGNED_UPDATE).split() == [
        IU_FIXED_SIGNED_UPDATE, IU_FIXED_TOPIC_BEFORE_UPDATE, PR_BASE_WITH_STPORT
    ], "unexpected signed update ancestry"
    assert compare("rev-parse", IU_FIXED_SIGNED_UPDATE + "^{tree}").strip() == IU_FIXED_UPDATE_TREE, "unexpected signed update tree"
    assert compare("rev-parse", topic + "^{tree}").strip() == compare("rev-parse", "HEAD^{tree}").strip(), "checkout tree differs from candidate"
    _modified_stport(compare, PR_BASE_BEFORE_STPORT, PR_BASE_WITH_STPORT)
    _modified_stport(compare, IU_FIXED_TOPIC_BEFORE_UPDATE, IU_FIXED_SIGNED_UPDATE)
    delta = compare("diff", "--name-status", "--no-renames", IU_FIXED_SIGNED_UPDATE, topic, "--").splitlines()
    assert sorted(delta) == sorted("M\t" + path for path in GUARD_CHILD_PATHS), "candidate delta is not exactly three modified boundary files"
    for path in GUARD_CHILD_PATHS:
        for ref in (IU_FIXED_SIGNED_UPDATE, topic):
            line = compare("ls-tree", "--full-tree", ref, "--", path).strip()
            prefix = "100644 blob "
            assert line.startswith(prefix) and line.endswith("\t" + path), "candidate boundary file mode/type changed"
            blob = line[len(prefix):].split("\t", 1)[0]
            assert len(blob) == 40 and all(ch in "0123456789abcdef" for ch in blob), "candidate boundary blob invalid"
    for path, (before, after) in STPORT_BLOBS.items():
        _exact_blob(compare, PR_BASE_BEFORE_STPORT, path, before)
        _exact_blob(compare, IU_FIXED_TOPIC_BEFORE_UPDATE, path, before)
        for ref in (PR_BASE_WITH_STPORT, IU_FIXED_SIGNED_UPDATE, topic, "HEAD"):
            _exact_blob(compare, ref, path, after)


def verify_owned_paths(compare, changed, owned):
    # The base-owned files must never enter the IU manifest to bypass ancestry.
    assert owned.isdisjoint(STPORT_BLOBS), "ST-PORT belongs to the independently reviewed base"
    assert set(changed) == owned | set(STPORT_BLOBS), "IU changed paths differ from exact reviewed manifest plus ST-PORT"
    verify_reviewed_merge(compare)
    for path in STPORT_BLOBS:
        assert changed.pop(path) == "M", "invalid ST-PORT classification"
    assert set(changed) == owned, "IU changed paths differ from exact reviewed manifest"

def main():
    manifest = json.loads(pathlib.Path(MANIFEST).read_text(encoding="utf-8"))
    assert manifest["schema"] == 1 and manifest["baseline"] == BASELINE, "IU manifest baseline/version changed"
    new = manifest["new"]
    patches = manifest["patches"]
    assert not set(new).intersection(patches), "ambiguous IU ownership"
    assert MANIFEST not in new and MANIFEST not in patches, "manifest must not describe itself"
    owned = set(new) | set(patches) | {MANIFEST}
    for path in owned:
        parsed = pathlib.PurePosixPath(path)
        assert not parsed.is_absolute() and ".." not in parsed.parts and "\\" not in path, "IU path escapes Repository"
    if len(sys.argv) == 3 and sys.argv[1] == "--owns":
        # Callers must run the complete guard first. Membership alone is never
        # a validation result and cannot exempt a file from reconstruction.
        return 0 if sys.argv[2] in owned else 1
    assert len(sys.argv) == 1, "unsupported IU boundary arguments"
    subprocess.run(["git", "diff", "--exit-code", "HEAD", "--"], check=True)
    subprocess.run(["git", "merge-base", "--is-ancestor", BASELINE, "HEAD"], check=True)
    changed = {}
    for line in git("diff", "--name-status", BASELINE, "HEAD").splitlines():
        status, path = line.split("\t", 1)
        assert status in {"A", "M"}, "IU removed or renamed preserved source: " + path
        assert not (path.endswith(".sql") and status != "A"), "IU changed an existing Migration: " + path
        changed[path] = status
    verify_owned_paths(git, changed, owned)
    for path, expected in new.items():
        assert changed[path] == "A", "existing source reclassified as new: " + path
        assert digest(pathlib.Path(path).read_bytes()) == expected, "IU new source digest differs: " + path
    for path, patch in patches.items():
        assert changed[path] == "M", "IU reviewed source disappeared: " + path
        original = canonical(subprocess.check_output(["git", "show", BASELINE + ":" + path]))
        assert digest(original) == patch["before_sha256"], "IU original source differs: " + path
        expected = original.decode("utf-8")
        for edit in patch["edits"]:
            assert edit["old"] and expected.count(edit["old"]) == 1, "IU exact edit anchor drifted: " + path
            expected = expected.replace(edit["old"], edit["new"], 1)
        actual = canonical(pathlib.Path(path).read_bytes())
        assert actual == expected.encode("utf-8"), "IU source changed beyond exact reviewed patch: " + path
        assert digest(actual) == patch["after_sha256"], "IU reviewed result digest differs: " + path
    subprocess.run([sys.executable, "scripts/ci/iu-module-pin.py", BASELINE], check=True)
    subprocess.run([sys.executable, "scripts/ci/iu-workflow-preserve.py"], check=True)
    print(git("log", "-1", "--format=IU tested commit: %H%nIU tested tree: %T").strip())
    print(f"IU exact source boundary: PASS added={len(new)} modified={len(patches)} metadata=1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
