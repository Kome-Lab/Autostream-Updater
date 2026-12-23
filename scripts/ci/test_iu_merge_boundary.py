"""Synthetic immutable-boundary fixtures; does not invoke Git or Actions."""
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location(
    "iu_source_boundary", pathlib.Path(__file__).with_name("iu-source-boundary.py")
)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class MergeBoundary(unittest.TestCase):
    def test_exact_base_only_and_refusals(self):
        topic = "1" * 40
        history = ("rev-list", "--parents", "-n", "1")
        diff = ("diff", "--name-status", "--no-renames")
        baseline = guard.PR_BASE_BEFORE_STPORT
        fixed = guard.PR_BASE_WITH_STPORT
        merge = history + ("HEAD",)
        topic_history = history + (topic,)
        base_delta = diff + (baseline, fixed, "--")
        merge_delta = diff + (topic, "HEAD", "--")
        delta = "\n".join("M\t" + p for p in guard.STPORT_BLOBS)
        records = {
            merge: f"{'2' * 40} {fixed} {topic}",
            topic_history: f"{topic} {guard.IU_FIXED_CANDIDATE_PARENT}",
            base_delta: delta,
            merge_delta: delta,
        }
        for path, (before, after) in guard.STPORT_BLOBS.items():
            for ref, blob in ((baseline, before), (topic, before), (fixed, after), ("HEAD", after)):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {blob}\t{path}"
        guard.verify_reviewed_merge(lambda *args: records[args])
        corrupt = ("ls-tree", "--full-tree", "HEAD", "--", next(iter(guard.STPORT_BLOBS)))
        for key, replacement in (
            (merge, f"{'2' * 40} {'3' * 40} {topic}"),
            (topic_history, f"{topic} {'5' * 40}"),
            (topic_history, f"{topic} 6843a2b2c94cc380d46f9b9dd6fca6f2c3e54c8c"),
            (base_delta, delta + "\nM\tunexpected.py"),
            (merge_delta, delta + "\nM\ttopic-file.go"),
            (merge_delta, delta.splitlines()[0]),
            (corrupt, records[corrupt].replace("100644", "100755")),
            (corrupt, records[corrupt].replace("blob ", "blob " + "0" * 40)),
        ):
            with self.subTest(key=key, replacement=replacement):
                changed = {**records, key: replacement}
                with self.assertRaises(AssertionError):
                    guard.verify_reviewed_merge(lambda *args: changed[args])
