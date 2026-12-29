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

    def fixture_tidy(self, merged):
        old = self.fixture_split(False)
        prior = guard.TIDY_BASE
        q, x, tree = "d" * 40, "e" * 40, "f" * 40

        def remap(s):
            return s.replace("a" * 40, prior).replace("c" * 40, guard.TIDY_BASE_TREE)

        records = {
            tuple(prior if k == "HEAD" else prior + "^{tree}" if k == "HEAD^{tree}" else remap(k) for k in key): remap(value)
            for key, value in old.items()
        }
        history = ("rev-list", "--parents", "-n", "1")
        records[history + ("HEAD",)] = f"{x} {guard.SPLIT_BASE} {q}" if merged else f"{q} {prior}"
        records[history + (q,)] = f"{q} {prior}"
        records["rev-parse", q + "^{tree}"] = tree
        records["rev-parse", "HEAD^{tree}"] = tree
        records["diff", "--name-status", "--no-renames", prior, q, "--"] = "\n".join("M\t" + path for path in guard.TIDY_CI | {guard.TIDY_SUM})
        records["ls-tree", "--full-tree", prior, "--", guard.TIDY_SUM] = f"100644 blob {guard.TIDY_SUM_BEFORE}\t{guard.TIDY_SUM}"
        for ref in (q, "HEAD"):
            records["ls-tree", "--full-tree", ref, "--", guard.TIDY_SUM] = f"100644 blob {guard.TIDY_SUM_AFTER}\t{guard.TIDY_SUM}"
            for path, (_, after) in guard.SPLIT_TEST_BLOBS.items():
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {after}\t{path}"
        for path in guard.TIDY_CI:
            for ref in (prior, q, "HEAD"):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {'9' * 40}\t{path}"
        return records

    def test_tidy_exact_followup_and_merge(self):
        for merged in (False, True):
            with self.subTest(merged=merged):
                records = self.fixture_tidy(merged)
                guard.verify_tidy_successor(lambda *args: records[args])
                self.module_pin().verify_tidy_lineage(lambda *args: records[args[1:]])

    def test_tidy_wrong_lineage_scope_or_blob_refused(self):
        records = self.fixture_tidy(True)
        prior, q, x, wrong = guard.TIDY_BASE, "d" * 40, "e" * 40, "1" * 40
        history = ("rev-list", "--parents", "-n", "1")
        diff = ("diff", "--name-status", "--no-renames", prior, q, "--")
        cases = (
            ("merge_reversed", history + ("HEAD",), f"{x} {q} {guard.SPLIT_BASE}"),
            ("topic_wrong_parent", history + (q,), f"{q} {wrong}"),
            ("prior_wrong_tree", ("rev-parse", prior + "^{tree}"), wrong),
            ("checkout_wrong_tree", ("rev-parse", "HEAD^{tree}"), wrong),
            ("extra_path", diff, records[diff] + "\nM\tgo.mod"),
            ("missing_path", diff, "\n".join(records[diff].splitlines()[1:])),
        )
        for label, key, value in cases:
            with self.subTest(label=label):
                changed = {**records, key: value}
                with self.assertRaises(AssertionError):
                    guard.verify_tidy_successor(lambda *args: changed[args])
                with self.assertRaises(AssertionError):
                    self.module_pin().verify_tidy_lineage(lambda *args: changed[args[1:]])
        split_path = sorted(guard.SPLIT_TEST_BLOBS)[0]
        for key, path in (
            (("ls-tree", "--full-tree", prior, "--", guard.TIDY_SUM), guard.TIDY_SUM),
            (("ls-tree", "--full-tree", q, "--", guard.TIDY_SUM), guard.TIDY_SUM),
            (("ls-tree", "--full-tree", "HEAD", "--", split_path), split_path),
        ):
            with self.subTest(path=path), self.assertRaises(AssertionError):
                changed = {**records, key: f"100644 blob {wrong}\t{path}"}
                guard.verify_tidy_successor(lambda *args: changed[args])

    @staticmethod
    def module_pin():
        pin_spec = importlib.util.spec_from_file_location(
            "iu_module_pin", pathlib.Path(__file__).with_name("iu-module-pin.py")
        )
        pin = importlib.util.module_from_spec(pin_spec)
        pin_spec.loader.exec_module(pin)
        return pin

    def test_tidy_exact_checksum_inverse_and_negatives(self):
        import hashlib
        pin = self.module_pin()
        obsolete = b"obsolete-a\nobsolete-b\nobsolete-c\nobsolete-d\n"
        before = b"legacy-current-pin\n" + obsolete + b"current-evidence-pin\nlifecycle-pin\n"
        after = b"legacy-current-pin\ncurrent-evidence-pin\nlifecycle-pin\n"
        old_sha = hashlib.sha256(before).hexdigest()
        new_sha = hashlib.sha256(after).hexdigest()
        self.assertEqual(pin.verify_exact_prune(before, after, obsolete, old_sha, new_sha), before)
        for label, bad in (
            ("partial", before.replace(b"obsolete-a\n", b"")),
            ("other_deleted", after.replace(b"legacy-current-pin\n", b"")),
            ("added", after + b"extra-pin\n"),
            ("current_changed", after.replace(b"current-evidence-pin", b"wrong-pin")),
            ("reordered", b"current-evidence-pin\nlegacy-current-pin\nlifecycle-pin\n"),
        ):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                pin.verify_exact_prune(before, bad, obsolete, old_sha, new_sha)
        with self.assertRaises(AssertionError):
            pin.verify_exact_prune(before + obsolete, after, obsolete, old_sha, new_sha)

    def test_tidy_manifest_preserves_all_other_entries(self):
        import copy
        old = {"schema": 1, "baseline": guard.BASELINE, "new": {
            p: "old" for p in guard.TIDY_CI if p != guard.MANIFEST
        } | {"prior.go": "unchanged"}, "patches": {
            guard.TIDY_SUM: {"before_sha256": "before", "after_sha256": "old", "edits": [{"old": "x", "new": "y"}]},
            "prior2.go": {"before_sha256": "before", "after_sha256": "after", "edits": []},
        }}
        candidate = copy.deepcopy(old)
        candidate["patches"][guard.TIDY_SUM]["after_sha256"] = guard.TIDY_SUM_SHA
        candidate["patches"][guard.TIDY_SUM]["edits"].append({"old": "z", "new": ""})
        guard.verify_tidy_manifest(candidate, old)
        for label, edit in (
            ("prior_digest", lambda c: c["new"].__setitem__("prior.go", "changed")),
            ("rewritten_prior_patch", lambda c: c["patches"]["prior2.go"].__setitem__("after_sha256", "wrong")),
            ("wrong_sum_digest", lambda c: c["patches"][guard.TIDY_SUM].__setitem__("after_sha256", "wrong")),
            ("rewrite_old_sum_edit", lambda c: c["patches"][guard.TIDY_SUM]["edits"].__setitem__(0, {"old": "x", "new": "z"})),
            ("addition", lambda c: c["patches"][guard.TIDY_SUM]["edits"][-1].__setitem__("new", "extra")),
        ):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                bad = copy.deepcopy(candidate)
                edit(bad)
                guard.verify_tidy_manifest(bad, old)

    def fixture_capture(self, merged):
        prior = guard.CAPTURE_BASE
        q, x, tree = "a" * 40, "b" * 40, "c" * 40
        old = self.fixture_tidy(True)

        def remap(s):
            return s.replace("d" * 40, guard.CAPTURE_BASE_PARENTS[1]).replace("e" * 40, prior).replace("f" * 40, guard.CAPTURE_TREE)

        records = {
            tuple(prior if k == "HEAD" else prior + "^{tree}" if k == "HEAD^{tree}" else remap(k) for k in key): remap(value)
            for key, value in old.items()
        }
        history = ("rev-list", "--parents", "-n", "1")
        records[history + ("HEAD",)] = f"{x} {prior} {q}" if merged else f"{q} {prior}"
        records[history + (q,)] = f"{q} {prior}"
        records["rev-parse", q + "^{tree}"] = tree
        records["rev-parse", "HEAD^{tree}"] = tree
        records["diff", "--name-status", "--no-renames", prior, q, "--"] = "\n".join(
            ["A\t" + p for p in guard.CAPTURE_BLOBS] + ["M\t" + p for p in guard.CAPTURE_CI]
        )
        for path, sha in guard.CAPTURE_BLOBS.items():
            records["ls-tree", "--full-tree", prior, "--", path] = ""
            for ref in (q, "HEAD"):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {sha}\t{path}"
        for path in guard.CAPTURE_CI:
            for ref in (prior, q, "HEAD"):
                records["ls-tree", "--full-tree", ref, "--", path] = f"100644 blob {'9' * 40}\t{path}"
        return records

    def test_capture_exact_successor_and_merge(self):
        for merged in (False, True):
            with self.subTest(merged=merged):
                records = self.fixture_capture(merged)
                guard.verify_capture_successor(lambda *args: records[args])
                self.module_pin().verify_capture_lineage(lambda *args: records[args[1:]])

    def test_capture_wrong_lineage_scope_or_blob_refused(self):
        records = self.fixture_capture(True)
        prior, q, x, wrong = guard.CAPTURE_BASE, "a" * 40, "b" * 40, "1" * 40
        history = ("rev-list", "--parents", "-n", "1")
        diff = ("diff", "--name-status", "--no-renames", prior, q, "--")
        cases = (
            ("merge_reversed", history + ("HEAD",), f"{x} {q} {prior}"),
            ("topic_wrong_parent", history + (q,), f"{q} {wrong}"),
            ("prior_wrong_tree", ("rev-parse", prior + "^{tree}"), wrong),
            ("checkout_wrong_tree", ("rev-parse", "HEAD^{tree}"), wrong),
            ("extra_path", diff, records[diff] + "\nM\tgo.mod"),
            ("missing_path", diff, "\n".join(records[diff].splitlines()[1:])),
        )
        for label, key, value in cases:
            with self.subTest(label=label):
                changed = {**records, key: value}
                with self.assertRaises(AssertionError):
                    guard.verify_capture_successor(lambda *args: changed[args])
                with self.assertRaises(AssertionError):
                    self.module_pin().verify_capture_lineage(lambda *args: changed[args[1:]])
        path = sorted(guard.CAPTURE_BLOBS)[0]
        for ref, mode in ((prior, "100644"), (q, "100644"), ("HEAD", "100755")):
            with self.subTest(ref=ref), self.assertRaises(AssertionError):
                changed = {**records, ("ls-tree", "--full-tree", ref, "--", path): f"{mode} blob {wrong}\t{path}"}
                guard.verify_capture_successor(lambda *args: changed[args])

    def test_capture_manifest_preserves_prior_inventory(self):
        import copy
        anchor = "      - name: Preserve original v3 JSON and WS6-05 evidence\n"
        old = {"schema": 1, "baseline": guard.BASELINE, "new": {
            p: "old" for p in guard.CAPTURE_CI if p not in {guard.MANIFEST, guard.PAIR_WORKFLOW}
        } | {"prior.go": "unchanged"}, "patches": {
            guard.PAIR_WORKFLOW: {"before_sha256": "b", "after_sha256": "a", "edits": [{"old": "x", "new": "y"}]},
            "prior2.go": {"before_sha256": "b", "after_sha256": "a", "edits": []},
        }}
        candidate = copy.deepcopy(old)
        candidate["new"].update({path: "new" for path in guard.CAPTURE_BLOBS})
        candidate["patches"][guard.PAIR_WORKFLOW]["edits"].append({"old": anchor, "new": "step\n" + anchor})
        candidate["patches"][guard.PAIR_WORKFLOW]["after_sha256"] = "new"
        guard.verify_capture_manifest(candidate, old)
        for label, edit in (
            ("old_digest", lambda c: c["new"].__setitem__("prior.go", "changed")),
            ("extra", lambda c: c["new"].__setitem__("extra.go", "new")),
            ("prior_patch", lambda c: c["patches"]["prior2.go"].__setitem__("after_sha256", "new")),
            ("workflow_rewrite", lambda c: c["patches"][guard.PAIR_WORKFLOW]["edits"].__setitem__(0, {"old": "x", "new": "z"})),
            ("workflow_anchor", lambda c: c["patches"][guard.PAIR_WORKFLOW]["edits"][-1].__setitem__("old", "wrong")),
        ):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                bad = copy.deepcopy(candidate)
                edit(bad)
                guard.verify_capture_manifest(bad, old)
