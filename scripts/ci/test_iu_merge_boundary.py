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

    def fixture_pair(self, merged):
        old = self.fixture(True)
        c = guard.PAIR_BASE_PARENTS[1]
        m = guard.PAIR_BASE
        q, x, tree = "5" * 40, "6" * 40, "7" * 40
        def remap(s):
            return s.replace("1" * 40, c).replace("2" * 40, m).replace("3" * 40, guard.PAIR_BASE_TREE)
        records = {
            tuple(m if k == "HEAD" else m + "^{tree}" if k == "HEAD^{tree}" else remap(k) for k in key): remap(value)
            for key, value in old.items()
        }
        history = ("rev-list", "--parents", "-n", "1")
        records[history + ("HEAD",)] = f"{x} {m} {q}" if merged else f"{q} {m}"
        records[history + (q,)] = f"{q} {m}"
        records["rev-parse", q + "^{tree}"] = tree
        records["rev-parse", "HEAD^{tree}"] = tree
        records["diff", "--name-status", "--no-renames", m, q, "--"] = "\n".join(
            ["A\t" + path for path in guard.PAIR_PRODUCT_BLOBS] +
            ["M\t" + path for path in guard.PAIR_CI_PATHS]
        )
        for path, sha in guard.PAIR_PRODUCT_BLOBS.items():
            records["ls-tree", "--full-tree", m, "--", path] = ""
            for ref in (q, "HEAD"):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {sha}\t{path}"
        for path in guard.PAIR_CI_PATHS:
            for ref in (m, q, "HEAD"):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {'4' * 40}\t{path}"
        return records

    def test_ws406_exact_successor_and_merge(self):
        for merged in (False, True):
            with self.subTest(merged=merged):
                records = self.fixture_pair(merged)
                guard.verify_pair_successor(lambda *args: records[args])

    def test_ws406_wrong_ancestry_tree_scope_and_blob_refused(self):
        records = self.fixture_pair(True)
        m, q, x = guard.PAIR_BASE, "5" * 40, "6" * 40
        history = ("rev-list", "--parents", "-n", "1")
        diff = ("diff", "--name-status", "--no-renames", m, q, "--")
        p = next(iter(guard.PAIR_PRODUCT_BLOBS))
        ci = guard.PAIR_CI_PATHS[0]
        wrong = "8" * 40
        cases = (
            ("merge_reversed", history + ("HEAD",), f"{x} {q} {m}"),
            ("merge_extra_parent", history + ("HEAD",), f"{x} {m} {q} {wrong}"),
            ("topic_wrong_parent", history + (q,), f"{q} {wrong}"),
            ("topic_extra_parent", history + (q,), f"{q} {m} {wrong}"),
            ("base_wrong_tree", ("rev-parse", m + "^{tree}"), wrong),
            ("checkout_wrong_tree", ("rev-parse", "HEAD^{tree}"), wrong),
            ("extra_path", diff, records[diff] + "\nM\textra.go"),
            ("missing_path", diff, "\n".join(records[diff].splitlines()[1:])),
            ("pre_existing_product", ("ls-tree", "--full-tree", m, "--", p), f"100644 blob {wrong}\t{p}"),
            ("changed_product", ("ls-tree", "--full-tree", q, "--", p), f"100644 blob {wrong}\t{p}"),
            ("changed_checkout_product", ("ls-tree", "--full-tree", "HEAD", "--", p), f"100644 blob {wrong}\t{p}"),
            ("changed_ci_mode", ("ls-tree", "--full-tree", q, "--", ci), f"100755 blob {wrong}\t{ci}"),
        )
        for label, key, value in cases:
            with self.subTest(label=label), self.assertRaises(AssertionError):
                changed = {**records, key: value}
                guard.verify_pair_successor(lambda *args: changed[args])

    def test_ws406_manifest_exact_additive_scope(self):
        old = {"schema": 1, "baseline": guard.BASELINE, "new": {
            p: "old" for p in guard.GUARD_CHILD_PATHS if p != guard.MANIFEST
        } | {"prior.go": "unchanged"}, "patches": {
            guard.PAIR_WORKFLOW: {"before_sha256": "before", "after_sha256": "after", "edits": [{"old": "x", "new": "y"}]},
            "prior2.go": {"before_sha256": "before", "after_sha256": "after", "edits": []},
        }}
        import copy
        candidate = copy.deepcopy(old)
        candidate["new"].update({p: "new" for p in guard.PAIR_PRODUCT_BLOBS})
        candidate["patches"][guard.PAIR_WORKFLOW]["edits"].append({"old": "a", "new": "ab"})
        guard.verify_pair_manifest(candidate, old)
        for label, edit in (
            ("prior_digest", lambda c: c["new"].__setitem__("prior.go", "changed")),
            ("extra_path", lambda c: c["new"].__setitem__("extra.go", "other")),
            ("removed_pair", lambda c: c["new"].pop(next(iter(guard.PAIR_PRODUCT_BLOBS)))),
            ("prior_patch", lambda c: c["patches"]["prior2.go"].__setitem__("after_sha256", "wrong")),
            ("rewrite_workflow", lambda c: c["patches"][guard.PAIR_WORKFLOW]["edits"].__setitem__(0, {"old": "x", "new": "z"})),
        ):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                bad = copy.deepcopy(candidate)
                edit(bad)
                guard.verify_pair_manifest(bad, old)

    def fixture_split(self, merged):
        old = self.fixture_pair(True)
        m = guard.SPLIT_BASE
        q, x, tree = "a" * 40, "b" * 40, "c" * 40

        def remap(s):
            return s.replace("5" * 40, guard.SPLIT_BASE_PARENTS[1]).replace("6" * 40, m).replace("7" * 40, guard.SPLIT_BASE_TREE)

        records = {
            tuple(m if k == "HEAD" else m + "^{tree}" if k == "HEAD^{tree}" else remap(k) for k in key): remap(value)
            for key, value in old.items()
        }
        history = ("rev-list", "--parents", "-n", "1")
        records[history + ("HEAD",)] = f"{x} {m} {q}" if merged else f"{q} {m}"
        records[history + (q,)] = f"{q} {m}"
        records["rev-parse", q + "^{tree}"] = tree
        records["rev-parse", "HEAD^{tree}"] = tree
        records["diff", "--name-status", "--no-renames", m, q, "--"] = "\n".join(
            ["A\t" + path for path in guard.SPLIT_NEW_TESTS] +
            ["M\t" + path for path in guard.SPLIT_OLD_TESTS | set(guard.GUARD_CHILD_PATHS)]
        )
        for path, (before, after) in guard.SPLIT_TEST_BLOBS.items():
            records["ls-tree", "--full-tree", m, "--", path] = f"100644 blob {before}\t{path}" if before else ""
            if before:
                records["ls-tree", "--full-tree", guard.BASELINE, "--", path] = f"100644 blob {before}\t{path}"
            for ref in (q, "HEAD"):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {after}\t{path}"
        for path in guard.GUARD_CHILD_PATHS:
            for ref in (m, q, "HEAD"):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {'9' * 40}\t{path}"
        return records

    def test_source_split_exact_successor_and_merge(self):
        for merged in (False, True):
            with self.subTest(merged=merged):
                records = self.fixture_split(merged)
                guard.verify_split_successor(lambda *args: records[args])

    def test_source_split_wrong_lineage_scope_or_bytes_refused(self):
        records = self.fixture_split(True)
        m, q, x, wrong = guard.SPLIT_BASE, "a" * 40, "b" * 40, "d" * 40
        history = ("rev-list", "--parents", "-n", "1")
        diff = ("diff", "--name-status", "--no-renames", m, q, "--")
        old_path = sorted(guard.SPLIT_OLD_TESTS)[0]
        new_path = sorted(guard.SPLIT_NEW_TESTS)[0]
        ci = guard.GUARD_CHILD_PATHS[0]
        cases = (
            ("merge_reversed", history + ("HEAD",), f"{x} {q} {m}"),
            ("topic_wrong_parent", history + (q,), f"{q} {wrong}"),
            ("base_wrong_tree", ("rev-parse", m + "^{tree}"), wrong),
            ("checkout_wrong_tree", ("rev-parse", "HEAD^{tree}"), wrong),
            ("extra_path", diff, records[diff] + "\nM\textra.go"),
            ("missing_path", diff, "\n".join(records[diff].splitlines()[1:])),
            ("original_blob", ("ls-tree", "--full-tree", m, "--", old_path), f"100644 blob {wrong}\t{old_path}"),
            ("historical_blob", ("ls-tree", "--full-tree", guard.BASELINE, "--", old_path), f"100644 blob {wrong}\t{old_path}"),
            ("destination_exists", ("ls-tree", "--full-tree", m, "--", new_path), f"100644 blob {wrong}\t{new_path}"),
            ("moved_test_changed", ("ls-tree", "--full-tree", q, "--", new_path), f"100644 blob {wrong}\t{new_path}"),
            ("retained_test_changed", ("ls-tree", "--full-tree", "HEAD", "--", old_path), f"100644 blob {wrong}\t{old_path}"),
            ("wrong_ci_mode", ("ls-tree", "--full-tree", q, "--", ci), f"100755 blob {wrong}\t{ci}"),
        )
        for label, key, value in cases:
            with self.subTest(label=label), self.assertRaises(AssertionError):
                changed = {**records, key: value}
                guard.verify_split_successor(lambda *args: changed[args])

    def test_source_split_manifest_preserves_all_prior_patches(self):
        import copy
        old = {"schema": 1, "baseline": guard.BASELINE, "new": {
            p: "old" for p in guard.GUARD_CHILD_PATHS if p != guard.MANIFEST
        } | {"prior.go": "unchanged"}, "patches": {
            "prior2.go": {"before_sha256": "before", "after_sha256": "after", "edits": [{"old": "x", "new": "y"}]},
        }}
        candidate = copy.deepcopy(old)
        candidate["new"].update({p: "split" for p in guard.SPLIT_NEW_TESTS})
        candidate["patches"].update({p: {"before_sha256": "from", "after_sha256": "to", "edits": [{"old": "a", "new": "b"}]} for p in guard.SPLIT_OLD_TESTS})
        guard.verify_split_manifest(candidate, old)
        for label, edit in (
            ("prior_digest", lambda c: c["new"].__setitem__("prior.go", "changed")),
            ("extra_path", lambda c: c["new"].__setitem__("extra.go", "other")),
            ("missing_new", lambda c: c["new"].pop(next(iter(guard.SPLIT_NEW_TESTS)))),
            ("missing_patch", lambda c: c["patches"].pop(next(iter(guard.SPLIT_OLD_TESTS)))),
            ("rewrite_prior_patch", lambda c: c["patches"]["prior2.go"].__setitem__("after_sha256", "wrong")),
        ):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                bad = copy.deepcopy(candidate)
                edit(bad)
                guard.verify_split_manifest(bad, old)
