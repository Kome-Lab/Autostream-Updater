import importlib.util
import pathlib
import unittest

SPEC = importlib.util.spec_from_file_location("iu_workflow_preserve", pathlib.Path(__file__).with_name("iu-workflow-preserve.py"))
GUARD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GUARD)


class WorkflowPreservationTests(unittest.TestCase):
    baseline = "on: [pull_request]\njobs:\n  old:\n    steps:\n      - run: go test ./...\n"

    def test_append_test_job_passes(self):
        GUARD.verify(self.baseline, self.baseline + "  iu:\n    steps:\n      - run: bash scripts/ci/iu-checks.sh\n", "append")

    def test_legacy_step_change_fails(self):
        with self.assertRaises(AssertionError):
            GUARD.verify(self.baseline, self.baseline.replace("go test ./...", "true") + "  iu: {}\n", "append")

    def test_added_publisher_fails(self):
        for command in ["docker push example/image", "gh release create v1", "git push origin main", "uses: docker/build-push-action@abcdef", "contents: write", "${{ secrets.REAL_PROVIDER }}"]:
            with self.subTest(command=command), self.assertRaises(AssertionError):
                GUARD.verify(self.baseline, self.baseline + "      - run: " + command + "\n", "append")

    def test_updater_exact_two_extensions_only(self):
        before = GUARD.UPDATER_CHECKOUT + GUARD.UPDATER_PIN + "      - run: go test ./...\n"
        after = before.replace(GUARD.UPDATER_CHECKOUT, GUARD.UPDATER_CHECKOUT_NEW).replace(GUARD.UPDATER_PIN, GUARD.UPDATER_PIN + GUARD.UPDATER_IU)
        GUARD.verify(before, after, "updater")
        GUARD.verify(before, after + "  crossrepo:\n    steps:\n      - run: go test -tags=iu_crossrepo ./internal/product\n", "updater")
        with self.assertRaises(AssertionError):
            GUARD.verify(before, after + "      - run: docker push example/image\n", "updater")
        with self.assertRaises(AssertionError):
            GUARD.verify(before, after.replace("go test ./...", "true"), "updater")


    def test_ws6_named_test_only_addition_is_separate_from_legacy_steps(self):
        fixture = "name: v3 Release Return Requirements\non:\n  pull_request:\n    branches: [v3-dev]\n\npermissions:\n  contents: read\njobs:\n  v3-release-requirements-checks:\n    steps:\n      - uses: actions/checkout@" + "a" * 40 + "\n        with:\n          fetch-depth: 0\n          persist-credentials: false\n      - uses: actions/setup-go@" + "b" * 40 + "\n        with:\n          go-version: '1.26.5'\n      - run: bash scripts/ci/ws6-checks.sh\n"
        GUARD.verify_ws6_addition(fixture)
        for before, after in [("[v3-dev]", "[main]"), ("contents: read", "contents: write"), ("1.26.5", "1.27.0"), ("scripts/ci/ws6-checks.sh", "true")]:
            with self.subTest(change=after), self.assertRaises(AssertionError):
                GUARD.verify_ws6_addition(fixture.replace(before, after))
        for addition in ["      - run: docker push example/image\n", "      - run: gh release create v3\n", "      - continue-on-error: true\n", "      - uses: actions/checkout@main\n", "      - name: unpinned\n        uses: actions/checkout@main\n"]:
            with self.subTest(addition=addition), self.assertRaises(AssertionError):
                GUARD.verify_ws6_addition(fixture + addition)


if __name__ == "__main__":
    unittest.main()
