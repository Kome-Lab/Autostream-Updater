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


# WS4-06 successor: bind one reviewed child of the fixed integrated R07 base.
PAIR_BASE = "3d0df14f1b01fdc32fa5ad21ee7ea912be718c37"
PAIR_BASE_TREE = "238233ab7d6524ded9d8aedbd78bc1265b9fcd03"
PAIR_BASE_PARENTS = (PR_BASE_WITH_STPORT, "1a31666d73c33f1448a9e91a8a82ebe317c5a7c7")
PAIR_PRODUCT_BLOBS = {
    "internal/hostruntime/v3_self_update/descriptor.go": "c9945a831adb4876bdbeab1fc886866cc7e7d1fa",
    "internal/hostruntime/v3_self_update/evaluator_test.go": "c29fe6aa7216d82fa8252d527c03a0b1f4161641",
    "internal/hostruntime/v3_self_update/evaluator.go": "e12a994cd98924f082e63afedbf5ed0f14555dbb",
    "internal/hostruntime/v3_self_update/receipt_test.go": "88ee239a535011849447b31af771d76b509d47ee",
    "internal/hostruntime/v3_self_update/receipt.go": "63a9fd8d2c107af7eb3db30613dbb00edf89ea2f",
}
PAIR_WORKFLOW = ".github/workflows/v3-dev-ci.yml"
PAIR_CI_PATHS = (*GUARD_CHILD_PATHS, PAIR_WORKFLOW)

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


def verify_pair_successor(compare):
    checkout = compare("rev-list", "--parents", "-n", "1", "HEAD").split()
    assert len(checkout) in (2, 3), "unexpected WS4-06 checkout ancestry"
    if len(checkout) == 2:
        assert checkout[1] == PAIR_BASE, "wrong WS4-06 direct parent"
        topic = checkout[0]
    else:
        assert checkout[1] == PAIR_BASE, "wrong WS4-06 first merge parent"
        topic = checkout[2]
    assert compare("rev-list", "--parents", "-n", "1", topic).split() == [
        topic, PAIR_BASE
    ], "WS4-06 candidate is not a direct child"
    assert compare("rev-list", "--parents", "-n", "1", PAIR_BASE).split() == [
        PAIR_BASE, *PAIR_BASE_PARENTS
    ], "WS4-06 fixed base ancestry differs"
    assert compare("rev-parse", PAIR_BASE + "^{tree}").strip() == PAIR_BASE_TREE, "WS4-06 fixed base tree differs"
    assert compare("rev-parse", topic + "^{tree}").strip() == compare("rev-parse", "HEAD^{tree}").strip(), "WS4-06 checkout tree differs"
    # Re-run the original strict historical verification against the exact M,
    # not an arbitrary ancestor or a tree-equivalent replacement.
    def fixed_base_compare(*args):
        return compare(*(PAIR_BASE if a == "HEAD" else PAIR_BASE + "^{tree}" if a == "HEAD^{tree}" else a for a in args))
    verify_reviewed_merge(fixed_base_compare)
    expected = ["A\t" + p for p in PAIR_PRODUCT_BLOBS] + ["M\t" + p for p in PAIR_CI_PATHS]
    delta = compare("diff", "--name-status", "--no-renames", PAIR_BASE, topic, "--").splitlines()
    assert sorted(delta) == sorted(expected), "WS4-06 candidate delta differs from reviewed scope"
    for path, sha in PAIR_PRODUCT_BLOBS.items():
        assert not compare("ls-tree", "--full-tree", PAIR_BASE, "--", path).strip(), "WS4-06 source was not new"
        _exact_blob(compare, topic, path, sha)
        _exact_blob(compare, "HEAD", path, sha)
    for path in PAIR_CI_PATHS:
        for ref in (PAIR_BASE, topic, "HEAD"):
            line = compare("ls-tree", "--full-tree", ref, "--", path).strip()
            assert line.startswith("100644 blob ") and line.endswith("\t" + path), "WS4-06 CI mode/type changed"
            blob = line[len("100644 blob "):].split("\t", 1)[0]
            assert len(blob) == 40 and all(ch in "0123456789abcdef" for ch in blob), "WS4-06 CI blob invalid"


def verify_pair_manifest(manifest, old):
    assert set(manifest) == set(old) == {"schema", "baseline", "new", "patches"}, "WS4-06 manifest shape changed"
    assert manifest["schema"] == old["schema"] and manifest["baseline"] == old["baseline"], "WS4-06 historical manifest identity changed"
    new, old_new = manifest["new"], old["new"]
    changed_ci_new = set(GUARD_CHILD_PATHS) - {MANIFEST}
    assert set(new) == set(old_new) | set(PAIR_PRODUCT_BLOBS), "WS4-06 manifest additions differ"
    for path, value in old_new.items():
        if path not in changed_ci_new:
            assert new[path] == value, "WS4-06 changed a prior source digest"
    patches, old_patches = manifest["patches"], old["patches"]
    assert set(patches) == set(old_patches), "WS4-06 changed historical patch inventory"
    for path, prior in old_patches.items():
        if path != PAIR_WORKFLOW:
            assert patches[path] == prior, "WS4-06 changed a prior patch"
    prior, candidate = old_patches[PAIR_WORKFLOW], patches[PAIR_WORKFLOW]
    assert set(candidate) == set(prior) and candidate["before_sha256"] == prior["before_sha256"], "WS4-06 workflow patch baseline changed"
    assert candidate["edits"][:-1] == prior["edits"] and len(candidate["edits"]) == len(prior["edits"]) + 1, "WS4-06 workflow patch is not one additive edit"



# Generic CI maintenance: preserve the exact adopted Pair merge and move only
# two existing SQLite test groups into two additional same-package test files.
SPLIT_BASE = "1a08c81ecc6a0a0364254a146e0bbf3d1b3f4071"
SPLIT_BASE_TREE = "013ca807506013e7b36da2e79249e1e1409a8284"
SPLIT_BASE_PARENTS = (PAIR_BASE, "e4f3d131092a24c436cd64fdf411a7cb49e883af")
SPLIT_TEST_BLOBS = {
    "internal/localexecutor/registry/sqlite_preflight_test.go": ("c1bc032ec47e297b6a84f5d6f2028f131c9f5187", "c83789d2fa3efd35912a63390f763fde3d590ccf"),
    "internal/localexecutor/registry/sqlite_read_test.go": ("88bc36c4a8894ac9ba6d1a9e364fc70355c6b97a", "f3e92a7b4c2d149dbf29ba87bfabd10667d652ed"),
    "internal/localexecutor/registry/sqlite_preflight_unknown_test.go": (None, "0d8da9775e5296d04f8ee0452726c7f935c1abbf"),
    "internal/localexecutor/registry/sqlite_read_transaction_test.go": (None, "f8c9227189aafe98c0b740695ee71a85e605e3a3"),
}
SPLIT_NEW_TESTS = {p for p, (before, _) in SPLIT_TEST_BLOBS.items() if before is None}
SPLIT_OLD_TESTS = set(SPLIT_TEST_BLOBS) - SPLIT_NEW_TESTS


def verify_split_successor(compare):
    checkout = compare("rev-list", "--parents", "-n", "1", "HEAD").split()
    assert len(checkout) in (2, 3), "unexpected source split checkout ancestry"
    assert checkout[1] == SPLIT_BASE, "wrong source split base parent"
    topic = checkout[0] if len(checkout) == 2 else checkout[2]
    assert compare("rev-list", "--parents", "-n", "1", topic).split() == [
        topic, SPLIT_BASE
    ], "source split topic is not a direct child"
    assert compare("rev-list", "--parents", "-n", "1", SPLIT_BASE).split() == [
        SPLIT_BASE, *SPLIT_BASE_PARENTS
    ], "source split fixed base ancestry differs"
    assert compare("rev-parse", SPLIT_BASE + "^{tree}").strip() == SPLIT_BASE_TREE, "source split base tree differs"
    assert compare("rev-parse", topic + "^{tree}").strip() == compare("rev-parse", "HEAD^{tree}").strip(), "source split checkout tree differs"

    def fixed_base_compare(*args):
        return compare(*(SPLIT_BASE if a == "HEAD" else SPLIT_BASE + "^{tree}" if a == "HEAD^{tree}" else a for a in args))

    verify_pair_successor(fixed_base_compare)
    expected = ["A\t" + p for p in SPLIT_NEW_TESTS] + ["M\t" + p for p in SPLIT_OLD_TESTS | set(GUARD_CHILD_PATHS)]
    delta = compare("diff", "--name-status", "--no-renames", SPLIT_BASE, topic, "--").splitlines()
    assert sorted(delta) == sorted(expected), "source split candidate delta differs from reviewed scope"
    for path, (before, after) in SPLIT_TEST_BLOBS.items():
        if before is None:
            assert not compare("ls-tree", "--full-tree", SPLIT_BASE, "--", path).strip(), "split test destination was not new"
        else:
            _exact_blob(compare, SPLIT_BASE, path, before)
            _exact_blob(compare, BASELINE, path, before)
        _exact_blob(compare, topic, path, after)
        _exact_blob(compare, "HEAD", path, after)
    for path in GUARD_CHILD_PATHS:
        for ref in (SPLIT_BASE, topic, "HEAD"):
            line = compare("ls-tree", "--full-tree", ref, "--", path).strip()
            assert line.startswith("100644 blob ") and line.endswith("\t" + path), "source split CI mode/type changed"
            blob = line[len("100644 blob "):].split("\t", 1)[0]
            assert len(blob) == 40 and all(ch in "0123456789abcdef" for ch in blob), "source split CI blob invalid"


def verify_split_manifest(manifest, old):
    assert set(manifest) == set(old) == {"schema", "baseline", "new", "patches"}, "source split manifest shape changed"
    assert manifest["schema"] == old["schema"] and manifest["baseline"] == old["baseline"], "source split historical manifest identity changed"
    new, old_new = manifest["new"], old["new"]
    changed_ci_new = set(GUARD_CHILD_PATHS) - {MANIFEST}
    assert set(new) == set(old_new) | SPLIT_NEW_TESTS, "source split added path inventory differs"
    for path, value in old_new.items():
        if path not in changed_ci_new:
            assert new[path] == value, "source split changed a prior source digest"
    patches, old_patches = manifest["patches"], old["patches"]
    assert set(patches) == set(old_patches) | SPLIT_OLD_TESTS, "source split modified path inventory differs"
    for path, prior in old_patches.items():
        assert patches[path] == prior, "source split changed a prior exact patch"


# Tidy-only follow-up of the exact reviewed source-split topic Q.
TIDY_BASE = "780abd690ea161367538a48e66a8ae54f6909365"
TIDY_BASE_TREE = "92a1482c9bc57f2588395cb56f37eca1eba39011"
TIDY_SUM = "go.sum"
TIDY_SUM_BEFORE = "25f97cc05f323a20e9c892648ccd1f797b50b486"
TIDY_SUM_AFTER = "ab6aeaa5f472e8b7fa1b48fd7da7227677569d21"
TIDY_SUM_SHA = "8d05c87a48b16282a5764a6adbd2c3c13fce4085e7f20afef5bc400c5fb4a88b"
TIDY_PIN_GUARD = "scripts/ci/iu-module-pin.py"
TIDY_CI = set(GUARD_CHILD_PATHS) | {TIDY_PIN_GUARD}


def verify_tidy_successor(compare):
    checkout = compare("rev-list", "--parents", "-n", "1", "HEAD").split()
    assert len(checkout) in (2, 3), "unexpected tidy checkout ancestry"
    if len(checkout) == 2:
        assert checkout[1] == TIDY_BASE, "wrong tidy direct parent"
        topic = checkout[0]
    else:
        assert checkout[1] == SPLIT_BASE, "wrong tidy merge base"
        topic = checkout[2]
    assert compare("rev-list", "--parents", "-n", "1", topic).split() == [
        topic, TIDY_BASE
    ], "tidy candidate is not direct child"
    assert compare("rev-list", "--parents", "-n", "1", TIDY_BASE).split() == [
        TIDY_BASE, SPLIT_BASE
    ], "tidy fixed parent ancestry differs"
    assert compare("rev-parse", TIDY_BASE + "^{tree}").strip() == TIDY_BASE_TREE, "tidy fixed parent tree differs"
    assert compare("rev-parse", topic + "^{tree}").strip() == compare("rev-parse", "HEAD^{tree}").strip(), "tidy checkout tree differs"

    def fixed_topic_compare(*args):
        return compare(*(TIDY_BASE if a == "HEAD" else TIDY_BASE + "^{tree}" if a == "HEAD^{tree}" else a for a in args))

    verify_split_successor(fixed_topic_compare)
    delta = compare("diff", "--name-status", "--no-renames", TIDY_BASE, topic, "--").splitlines()
    assert sorted(delta) == sorted("M\t" + p for p in TIDY_CI | {TIDY_SUM}), "tidy candidate delta differs from reviewed scope"
    _exact_blob(compare, TIDY_BASE, TIDY_SUM, TIDY_SUM_BEFORE)
    for ref in (topic, "HEAD"):
        _exact_blob(compare, ref, TIDY_SUM, TIDY_SUM_AFTER)
        for path, (_, after) in SPLIT_TEST_BLOBS.items():
            _exact_blob(compare, ref, path, after)
    for path in TIDY_CI:
        for ref in (TIDY_BASE, topic, "HEAD"):
            line = compare("ls-tree", "--full-tree", ref, "--", path).strip()
            assert line.startswith("100644 blob ") and line.endswith("\t" + path), "tidy CI mode/type changed"
            blob = line[len("100644 blob "):].split("\t", 1)[0]
            assert len(blob) == 40 and all(ch in "0123456789abcdef" for ch in blob), "tidy CI blob invalid"


def verify_tidy_manifest(manifest, old):
    assert set(manifest) == set(old) == {"schema", "baseline", "new", "patches"}, "tidy manifest shape changed"
    assert manifest["schema"] == old["schema"] and manifest["baseline"] == old["baseline"], "tidy historical manifest identity changed"
    new, old_new = manifest["new"], old["new"]
    assert set(new) == set(old_new), "tidy new inventory changed"
    for path, value in old_new.items():
        if path not in TIDY_CI - {MANIFEST}:
            assert new[path] == value, "tidy prior source digest changed"
    patches, old_patches = manifest["patches"], old["patches"]
    assert set(patches) == set(old_patches), "tidy patch inventory changed"
    for path, prior in old_patches.items():
        if path != TIDY_SUM:
            assert patches[path] == prior, "tidy prior exact patch changed"
    prior, candidate = old_patches[TIDY_SUM], patches[TIDY_SUM]
    assert set(candidate) == set(prior) and candidate["before_sha256"] == prior["before_sha256"], "tidy checksum preimage changed"
    assert candidate["after_sha256"] == TIDY_SUM_SHA, "tidy checksum digest differs"
    assert candidate["edits"][:-1] == prior["edits"] and len(candidate["edits"]) == len(prior["edits"]) + 1, "tidy checksum patch is not one exact removal"
    assert candidate["edits"][-1]["old"] and candidate["edits"][-1]["new"] == "", "tidy checksum edit is not deletion"

CAPTURE_BASE = "f393cd150ae00e2a727f510fcd9cdb26e67acec6"
CAPTURE_TREE = "58739aeaa1ca0b9ad4860d553d357a5373e1fa24"
CAPTURE_BASE_PARENTS = (SPLIT_BASE, "0d057bc30ccdac9c0dd490a434d5d853722acd8d")
CAPTURE_BLOBS = {
    "internal/releasecapture/file_linux.go": "f4aa8ff59ddecf929649f303ec43a448e0545dfa",
    "internal/releasecapture/file_other.go": "5687167d4de93fb5af3a227984a35d74d0cae60e",
    "internal/releasecapture/producer_linux_test.go": "d82da5393e35e3095a5adc242c0e13193d804895",
    "internal/releasecapture/producer.go": "23111733cce1ab0f7941da44c269c8fadc623656",
    "internal/releasecapture/projection.go": "f241f04237ae74e1b2cb5ce760019abbfeb10017",
    "scripts/ci/ws6-02-required-tests.txt": "c9eb264d0352b2a31c2c29aee11aebc3cafb1b46",
    "tools/capture-v3-release-requirements/main_linux_test.go": "6d6ba8ff1de91d328b8b40bc7d9727600cb792c4",
    "tools/capture-v3-release-requirements/main.go": "f27d9bb26bbd1f3a490262b9ebbff161c0339831",
}
CAPTURE_CI = TIDY_CI | {PAIR_WORKFLOW}


def verify_capture_successor(compare):
    history = ("rev-list", "--parents", "-n", "1")
    checkout = compare(*history, "HEAD").split()
    assert len(checkout) in (2, 3) and checkout[1] == CAPTURE_BASE, "capture checkout base differs"
    topic = checkout[-1] if len(checkout) == 3 else checkout[0]
    assert compare(*history, topic).split() == [topic, CAPTURE_BASE], "capture topic is not direct child"
    assert compare(*history, CAPTURE_BASE).split() == [CAPTURE_BASE, *CAPTURE_BASE_PARENTS], "capture fixed ancestry differs"
    assert compare("rev-parse", CAPTURE_BASE + "^{tree}").strip() == CAPTURE_TREE, "capture fixed tree differs"
    assert compare("rev-parse", topic + "^{tree}").strip() == compare("rev-parse", "HEAD^{tree}").strip(), "capture checkout tree differs"

    def fixed_compare(*args):
        return compare(*(CAPTURE_BASE if a == "HEAD" else CAPTURE_BASE + "^{tree}" if a == "HEAD^{tree}" else a for a in args))

    verify_tidy_successor(fixed_compare)
    delta = compare("diff", "--name-status", "--no-renames", CAPTURE_BASE, topic, "--").splitlines()
    assert sorted(delta) == sorted(["A\t" + p for p in CAPTURE_BLOBS] + ["M\t" + p for p in CAPTURE_CI]), "capture exact scope differs"
    for path, blob in CAPTURE_BLOBS.items():
        assert not compare("ls-tree", "--full-tree", CAPTURE_BASE, "--", path).strip(), "capture path already existed"
        for ref in (topic, "HEAD"):
            _exact_blob(compare, ref, path, blob)
    for path in CAPTURE_CI:
        for ref in (CAPTURE_BASE, topic, "HEAD"):
            line = compare("ls-tree", "--full-tree", ref, "--", path).strip()
            assert line.startswith("100644 blob ") and line.endswith("\t" + path), "capture CI mode/type differs"
            blob = line[len("100644 blob "):].split("\t", 1)[0]
            assert len(blob) == 40 and all(ch in "0123456789abcdef" for ch in blob), "capture CI blob invalid"


def verify_capture_manifest(manifest, old):
    assert set(manifest) == set(old) == {"schema", "baseline", "new", "patches"}, "capture manifest shape differs"
    assert manifest["schema"] == old["schema"] and manifest["baseline"] == old["baseline"], "capture baseline differs"
    new, prior = manifest["new"], old["new"]
    assert set(new) == set(prior) | set(CAPTURE_BLOBS), "capture additions differ"
    assert set(CAPTURE_BLOBS).isdisjoint(prior), "capture overlaps prior additions"
    for path in prior:
        if path not in CAPTURE_CI - {MANIFEST, PAIR_WORKFLOW}:
            assert new[path] == prior[path], "capture prior source digest differs"
    patches, prior_patches = manifest["patches"], old["patches"]
    assert set(patches) == set(prior_patches), "capture prior patch inventory differs"
    for path in prior_patches:
        if path != PAIR_WORKFLOW:
            assert patches[path] == prior_patches[path], "capture prior exact patch differs"
    before, after = prior_patches[PAIR_WORKFLOW], patches[PAIR_WORKFLOW]
    assert set(after) == set(before) and after["before_sha256"] == before["before_sha256"], "capture workflow preimage differs"
    assert after["edits"][:-1] == before["edits"] and len(after["edits"]) == len(before["edits"]) + 1, "capture workflow existing edits changed"
    anchor = "      - name: Preserve original v3 JSON and WS6-05 evidence\n"
    assert after["edits"][-1]["old"] == anchor and after["edits"][-1]["new"].endswith(anchor), "capture workflow append differs"

def verify_owned_paths(compare, changed, owned, tidy=False, capture=False):
    # The base-owned files must never enter the IU manifest to bypass ancestry.
    assert owned.isdisjoint(STPORT_BLOBS), "ST-PORT belongs to the independently reviewed base"
    assert set(changed) == owned | set(STPORT_BLOBS), "IU changed paths differ from exact reviewed manifest plus ST-PORT"
    if capture:
        assert set(CAPTURE_BLOBS).issubset(owned), "capture incomplete inventory"
        verify_capture_successor(compare)
    elif tidy:
        assert set(SPLIT_TEST_BLOBS).issubset(owned), "incomplete tidy split inventory"
        verify_tidy_successor(compare)
    elif set(SPLIT_TEST_BLOBS).intersection(owned):
        assert set(SPLIT_TEST_BLOBS).issubset(owned), "incomplete source split inventory"
        verify_split_successor(compare)
    elif set(PAIR_PRODUCT_BLOBS).intersection(owned):
        assert set(PAIR_PRODUCT_BLOBS).issubset(owned), "WS4-06 incomplete product inventory"
        verify_pair_successor(compare)
    else:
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
    tidy = patches.get(TIDY_SUM, {}).get("after_sha256") == TIDY_SUM_SHA
    capture = bool(set(CAPTURE_BLOBS).intersection(new))
    if capture:
        prior = json.loads(git("show", TIDY_BASE + ":" + MANIFEST))
        old = json.loads(git("show", SPLIT_BASE + ":" + MANIFEST))
        historical = json.loads(git("show", PAIR_BASE + ":" + MANIFEST))
        fixed = json.loads(git("show", CAPTURE_BASE + ":" + MANIFEST))
        verify_pair_manifest(old, historical)
        verify_split_manifest(prior, old)
        verify_tidy_manifest(fixed, prior)
        verify_capture_manifest(manifest, fixed)
    elif tidy:
        prior = json.loads(git("show", TIDY_BASE + ":" + MANIFEST))
        old = json.loads(git("show", SPLIT_BASE + ":" + MANIFEST))
        historical = json.loads(git("show", PAIR_BASE + ":" + MANIFEST))
        verify_pair_manifest(old, historical)
        verify_split_manifest(prior, old)
        verify_tidy_manifest(manifest, prior)
    elif SPLIT_NEW_TESTS.intersection(new) or SPLIT_OLD_TESTS.intersection(patches):
        old = json.loads(git("show", SPLIT_BASE + ":" + MANIFEST))
        historical = json.loads(git("show", PAIR_BASE + ":" + MANIFEST))
        verify_pair_manifest(old, historical)
        verify_split_manifest(manifest, old)
    elif set(PAIR_PRODUCT_BLOBS).intersection(new):
        old = json.loads(git("show", PAIR_BASE + ":" + MANIFEST))
        verify_pair_manifest(manifest, old)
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
    verify_owned_paths(git, changed, owned, tidy=tidy, capture=capture)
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
