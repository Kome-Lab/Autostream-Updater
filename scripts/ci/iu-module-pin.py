#!/usr/bin/env python3
"""Permit only the reviewed independent lifecycle module dependency addition."""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile

MODULE = "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
VERSION = "v0.0.0-20261115145906-d32ea3514b1c"
COMMIT = "d32ea3514b1c1010391caae0348b0ff9e751f447"
ZIP_SUM = "h1:HfswOPIR7VcFoko8a5LL0YqtRP1UGc6wfuFyggBOIXo="
MOD_SUM = "h1:4mdtG844J5jWEQgB78LBHQEjzbhK+qc0ACLS7+Vlmzw="



# Exact reviewed successor of the source-limit repair; never general checksum pruning.
TIDY_BASELINE = "cdc106ab795623e41e2fe42a73c598c782e5c8de"
TIDY_BASE = "780abd690ea161367538a48e66a8ae54f6909365"
TIDY_BASE_TREE = "92a1482c9bc57f2588395cb56f37eca1eba39011"
TIDY_MERGE_BASE = "1a08c81ecc6a0a0364254a146e0bbf3d1b3f4071"
TIDY_BEFORE_SHA = "66ce5677bbd695794343bb6fd99190c6521d8bff76f828f5fbcf5a7ab90115a8"
TIDY_AFTER_SHA = "8d05c87a48b16282a5764a6adbd2c3c13fce4085e7f20afef5bc400c5fb4a88b"
TIDY_REMOVED = (
    "github.com/Kome-Lab/Autostream-Contracts/v3evidence v0.0.0-20261112114129-c53da46de667 h1:474ljZEM27M6vK9LrSgoiUWpx4eyjt/1GbJld1Zt60Y=\n"
    "github.com/Kome-Lab/Autostream-Contracts/v3evidence v0.0.0-20261112114129-c53da46de667/go.mod h1:5qiLRYYDPqmluMD9xBGaY2pLzpzkwZROO7aHhwWeN4w=\n"
    "github.com/Kome-Lab/Autostream-Contracts/v3evidence v0.0.0-20261113091349-790be850e98c h1:mPjZcr5gQpu7xU4fUrW8Kb388WssEQE00ksmnTKyZQQ=\n"
    "github.com/Kome-Lab/Autostream-Contracts/v3evidence v0.0.0-20261113091349-790be850e98c/go.mod h1:5qiLRYYDPqmluMD9xBGaY2pLzpzkwZROO7aHhwWeN4w=\n"
).encode("ascii")
TIDY_PATHS = {
    "go.sum", "scripts/ci/iu-module-pin.py", "scripts/ci/iu-source-boundary.py",
    "scripts/ci/test_iu_merge_boundary.py", "scripts/ci/iu-source-patches.json",
}


def verify_exact_prune(before, after, removed, before_sha, after_sha):
    assert hashlib.sha256(before).hexdigest() == before_sha, "fixed prior checksum bytes differ"
    assert removed and before.count(removed) == 1, "exact obsolete checksum span differs"
    index = before.index(removed)
    assert index == 0 or before[index - 1:index] == b"\n", "checksum removal not at line boundary"
    assert removed.endswith(b"\n"), "checksum removal lacks complete lines"
    assert hashlib.sha256(after).hexdigest() == after_sha, "fixed pruned checksum bytes differ"
    assert before[:index] + before[index + len(removed):] == after, "nonexact checksum pruning"
    assert after[:index] + removed + after[index:] == before, "checksum inverse differs"
    return before


def verify_tidy_lineage(compare):
    history = ("git", "rev-list", "--parents", "-n", "1")
    checkout = compare(*history, "HEAD").split()
    assert len(checkout) in (2, 3), "invalid tidy checkout ancestry"
    if len(checkout) == 2:
        assert checkout[1] == TIDY_BASE, "tidy topic parent differs"
        topic = checkout[0]
    else:
        assert checkout[1] == TIDY_MERGE_BASE, "tidy merge base differs"
        topic = checkout[2]
    assert compare(*history, topic).split() == [topic, TIDY_BASE], "tidy topic is not direct child"
    assert compare(*history, TIDY_BASE).split() == [TIDY_BASE, TIDY_MERGE_BASE], "fixed tidy ancestor differs"
    assert compare("git", "rev-parse", TIDY_BASE + "^{tree}").strip() == TIDY_BASE_TREE, "fixed tidy ancestor tree differs"
    assert compare("git", "rev-parse", topic + "^{tree}").strip() == compare("git", "rev-parse", "HEAD^{tree}").strip(), "tidy checkout tree differs"
    delta = compare("git", "diff", "--name-status", "--no-renames", TIDY_BASE, topic, "--").splitlines()
    assert sorted(delta) == sorted("M\t" + p for p in TIDY_PATHS), "tidy scope differs"


CAPTURE_BASE = "f393cd150ae00e2a727f510fcd9cdb26e67acec6"
CAPTURE_TREE = "58739aeaa1ca0b9ad4860d553d357a5373e1fa24"
CAPTURE_PARENTS = (TIDY_MERGE_BASE, "0d057bc30ccdac9c0dd490a434d5d853722acd8d")
CAPTURE_NEW = {
    "internal/releasecapture/file_linux.go",
    "internal/releasecapture/file_other.go",
    "internal/releasecapture/producer_linux_test.go",
    "internal/releasecapture/producer.go",
    "internal/releasecapture/projection.go",
    "scripts/ci/ws6-02-required-tests.txt",
    "tools/capture-v3-release-requirements/main_linux_test.go",
    "tools/capture-v3-release-requirements/main.go",
}
CAPTURE_CI = (TIDY_PATHS - {"go.sum"}) | {".github/workflows/v3-dev-ci.yml"}


def verify_capture_lineage(compare):
    history = ("git", "rev-list", "--parents", "-n", "1")
    checkout = compare(*history, "HEAD").split()
    assert len(checkout) in (2, 3) and checkout[1] == CAPTURE_BASE, "capture checkout ancestry differs"
    topic = checkout[-1] if len(checkout) == 3 else checkout[0]
    assert compare(*history, topic).split() == [topic, CAPTURE_BASE], "capture topic is not direct child"
    assert compare(*history, CAPTURE_BASE).split() == [CAPTURE_BASE, *CAPTURE_PARENTS], "capture fixed ancestry differs"
    assert compare("git", "rev-parse", CAPTURE_BASE + "^{tree}").strip() == CAPTURE_TREE, "capture fixed tree differs"
    assert compare("git", "rev-parse", topic + "^{tree}").strip() == compare("git", "rev-parse", "HEAD^{tree}").strip(), "capture checkout tree differs"
    delta = compare("git", "diff", "--name-status", "--no-renames", CAPTURE_BASE, topic, "--").splitlines()
    assert sorted(delta) == sorted(["A\t" + p for p in CAPTURE_NEW] + ["M\t" + p for p in CAPTURE_CI]), "capture scope differs"

    def fixed_compare(*args):
        return compare(*(CAPTURE_BASE if a == "HEAD" else CAPTURE_BASE + "^{tree}" if a == "HEAD^{tree}" else a for a in args))

    verify_tidy_lineage(fixed_compare)


def restore_reviewed_checksum_state(baseline, current):
    assert baseline == TIDY_BASELINE, "unexpected checksum historical baseline"
    checkout = command("git", "rev-list", "--parents", "-n", "1", "HEAD").split()
    if len(checkout) in (2, 3) and checkout[1] == CAPTURE_BASE:
        verify_capture_lineage(command)
    else:
        verify_tidy_lineage(command)
    old = command("git", "show", TIDY_BASE + ":go.sum").encode("utf-8")
    assert pathlib.Path("go.mod").read_bytes() == command("git", "show", TIDY_BASE + ":go.mod").encode("utf-8"), "tidy go.mod changed"
    return verify_exact_prune(old, current, TIDY_REMOVED, TIDY_BEFORE_SHA, TIDY_AFTER_SHA)

def command(*args):
    environment = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOTELEMETRY="off")
    return subprocess.check_output(args, env=environment).decode("utf-8")


def parsed_module(contents, directory, name):
    path = pathlib.Path(directory, name + ".mod")
    path.write_text(contents, encoding="utf-8", newline="\n")
    return json.loads(command("go", "mod", "edit", "-json", "-modfile=" + str(path)))


def verify_delta(baseline):
    original = command("git", "show", baseline + ":go.mod")
    current = pathlib.Path("go.mod").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="autostream-iu-module-") as temporary:
        before = parsed_module(original, temporary, "before")
        after = parsed_module(current, temporary, "after")
    assert before.get("Go") == after.get("Go") == "1.26.5", "Go version changed"
    assert not any(item["Path"] == MODULE for item in before.get("Require", [])), "baseline unexpectedly contains lifecycle module"
    added = [item for item in after.get("Require", []) if item["Path"] == MODULE]
    assert added == [{"Path": MODULE, "Version": VERSION}], "lifecycle require is absent, indirect or unpinned"
    after["Require"] = [item for item in after["Require"] if item["Path"] != MODULE]
    assert before == after, "existing module/API dependency pin changed"
    old_sums = command("git", "show", baseline + ":go.sum").splitlines()
    current_sums = pathlib.Path("go.sum").read_bytes()
    new_sums = current_sums.decode("utf-8").splitlines()
    expected = [f"{MODULE} {VERSION} {ZIP_SUM}", f"{MODULE} {VERSION}/go.mod {MOD_SUM}"]
    # Restore only the exact reviewed four-line inverse, then apply the original checks below.
    if [line for line in new_sums if line not in expected] != old_sums:
        restored = restore_reviewed_checksum_state(baseline, current_sums)
        new_sums = restored.decode("utf-8").splitlines()
    assert all(new_sums.count(line) == 1 for line in expected), "lifecycle checksums changed or missing"
    assert [line for line in new_sums if line not in expected] == old_sums, "existing go.sum pin changed"


def verify_download():
    selected = json.loads(command("go", "list", "-m", "-json", MODULE))
    assert selected.get("Version") == VERSION and not selected.get("Replace"), "selected module is replaced or unpinned"
    downloaded = json.loads(command("go", "mod", "download", "-json", MODULE + "@" + VERSION))
    assert not downloaded.get("Error"), "module download failed"
    assert downloaded.get("Sum") == ZIP_SUM and downloaded.get("GoModSum") == MOD_SUM, "downloaded lifecycle bytes differ"
    if downloaded.get("Origin"):
        assert downloaded["Origin"].get("Hash") == COMMIT, "module origin commit differs"
        assert downloaded["Origin"].get("Subdir") == "v3lifecycle", "module origin subdirectory differs"
    print(f"IU lifecycle module: {VERSION} commit={COMMIT} zip={ZIP_SUM} go.mod={MOD_SUM}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("baseline")
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    verify_delta(args.baseline)
    if args.download:
        verify_download()
    print("IU module addition and every existing pin: PASS")


if __name__ == "__main__":
    main()
