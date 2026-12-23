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
    def fixture(self, merged):
        candidate = "1" * 40
        checkout = "2" * 40 if merged else candidate
        tree = "3" * 40
        history = ("rev-list", "--parents", "-n", "1")
        diff = ("diff", "--name-status", "--no-renames")
        old, base = guard.PR_BASE_BEFORE_STPORT, guard.PR_BASE_WITH_STPORT
        h, u = guard.IU_FIXED_TOPIC_BEFORE_UPDATE, guard.IU_FIXED_SIGNED_UPDATE
        stport = "\n".join("M\t" + p for p in guard.STPORT_BLOBS)
        child = "\n".join("M\t" + p for p in guard.GUARD_CHILD_PATHS)
        records = {
            history + ("HEAD",): f"{checkout} {base} {candidate}" if merged else f"{candidate} {u}",
            history + (candidate,): f"{candidate} {u}",
            history + (u,): f"{u} {h} {base}",
            ("rev-parse", u + "^{tree}"): guard.IU_FIXED_UPDATE_TREE,
            ("rev-parse", candidate + "^{tree}"): tree,
            ("rev-parse", "HEAD^{tree}"): tree,
            diff + (old, base, "--"): stport,
            diff + (h, u, "--"): stport,
            diff + (u, candidate, "--"): child,
        }
        for path in guard.GUARD_CHILD_PATHS:
            for ref in (u, candidate):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {'4' * 40}\t{path}"
        for path, (before, after) in guard.STPORT_BLOBS.items():
            for ref, blob in ((old, before), (h, before), (base, after), (u, after), (candidate, after), ("HEAD", after)):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {blob}\t{path}"
        return records

    def test_direct_candidate(self):
        records = self.fixture(False)
        guard.verify_reviewed_merge(lambda *args: records[args])

    def test_exact_pr_or_final_merge(self):
        records = self.fixture(True)
        guard.verify_reviewed_merge(lambda *args: records[args])

    def test_wrong_ancestry_tree_delta_and_modes_refused(self):
        records = self.fixture(True)
        candidate = "1" * 40
        checkout = "2" * 40
        history = ("rev-list", "--parents", "-n", "1")
        diff = ("diff", "--name-status", "--no-renames")
        old, base = guard.PR_BASE_BEFORE_STPORT, guard.PR_BASE_WITH_STPORT
        h, u = guard.IU_FIXED_TOPIC_BEFORE_UPDATE, guard.IU_FIXED_SIGNED_UPDATE
        extra = "5" * 40
        stport = records[diff + (old, base, "--")]
        child = records[diff + (u, candidate, "--")]
        stport_path = next(iter(guard.STPORT_BLOBS))
        boundary_path = guard.GUARD_CHILD_PATHS[0]
        changes = (
            ("reversed_final_parents", history + ("HEAD",), f"{checkout} {candidate} {base}"),
            ("wrong_final_base", history + ("HEAD",), f"{checkout} {extra} {candidate}"),
            ("extra_final_parent", history + ("HEAD",), f"{checkout} {base} {candidate} {extra}"),
            ("old_topic_parent", history + (candidate,), f"{candidate} {h}"),
            ("wrong_candidate_parent", history + (candidate,), f"{candidate} {extra}"),
            ("candidate_is_merge", history + (candidate,), f"{candidate} {u} {base}"),
            ("reversed_update_parents", history + (u,), f"{u} {base} {h}"),
            ("wrong_update_base", history + (u,), f"{u} {h} {extra}"),
            ("wrong_update_topic", history + (u,), f"{u} {extra} {base}"),
            ("extra_update_parent", history + (u,), f"{u} {h} {base} {extra}"),
            ("wrong_update_tree", ("rev-parse", u + "^{tree}"), extra),
            ("different_final_tree", ("rev-parse", "HEAD^{tree}"), extra),
            ("extra_base_delta", diff + (old, base, "--"), stport + "\nM\textra.py"),
            ("extra_update_delta", diff + (h, u, "--"), stport + "\nM\textra.py"),
            ("missing_update_delta", diff + (h, u, "--"), stport.splitlines()[0]),
            ("extra_candidate_delta", diff + (u, candidate, "--"), child + "\nM\textra.py"),
            ("missing_candidate_delta", diff + (u, candidate, "--"), "\n".join(child.splitlines()[:2])),
            ("renamed_candidate_path", diff + (u, candidate, "--"), child.replace("M\t", "R100\t", 1)),
            ("updated_boundary_mode", ("ls-tree", "--full-tree", candidate, "--", boundary_path), f"100755 blob {extra}\t{boundary_path}"),
            ("updated_boundary_blob_invalid", ("ls-tree", "--full-tree", candidate, "--", boundary_path), f"100644 blob BAD\t{boundary_path}"),
            ("old_topic_stport_blob", ("ls-tree", "--full-tree", h, "--", stport_path), f"100644 blob {extra}\t{stport_path}"),
            ("update_stport_blob", ("ls-tree", "--full-tree", u, "--", stport_path), f"100644 blob {extra}\t{stport_path}"),
            ("candidate_stport_blob", ("ls-tree", "--full-tree", candidate, "--", stport_path), f"100644 blob {extra}\t{stport_path}"),
            ("checkout_stport_mode", ("ls-tree", "--full-tree", "HEAD", "--", stport_path), f"100755 blob {extra}\t{stport_path}"),
        )
        for label, key, replacement in changes:
            with self.subTest(label=label):
                changed = {**records, key: replacement}
                with self.assertRaises(AssertionError):
                    guard.verify_reviewed_merge(lambda *args: changed[args])

    def test_direct_wrong_parent_refused(self):
        records = self.fixture(False)
        records["rev-list", "--parents", "-n", "1", "HEAD"] = f"{'1' * 40} {guard.IU_FIXED_TOPIC_BEFORE_UPDATE}"
        with self.assertRaises(AssertionError):
            guard.verify_reviewed_merge(lambda *args: records[args])

    def test_manifest_base_ownership_and_path_mismatch_refused(self):
        records = self.fixture(True)
        compare = lambda *args: records[args]
        owned = set(guard.GUARD_CHILD_PATHS)
        changed = dict.fromkeys(owned | set(guard.STPORT_BLOBS), "M")
        guard.verify_owned_paths(compare, changed.copy(), owned)
        for label, actual, declared in (
            ("base_claimed_by_manifest", changed, set(changed)),
            ("missing_base_path", dict.fromkeys(owned, "M"), owned),
            ("extra_unowned_path", {**changed, "extra.py": "M"}, owned),
            ("wrong_base_status", {**changed, next(iter(guard.STPORT_BLOBS)): "A"}, owned),
        ):
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    guard.verify_owned_paths(compare, actual.copy(), declared)
