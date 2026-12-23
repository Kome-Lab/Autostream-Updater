"""Synthetic controls for the WS6-05 original-stream verifier (no Go invocation)."""
import importlib.util
import json
import pathlib
import unittest


HERE = pathlib.Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("ws605", HERE / "ws6-05-json-evidence.py")
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


def event(package, action, test=None):
    result = {"Package": package, "Action": action}
    if test is not None:
        result["Test"] = test
    return json.dumps(result)


class WS605EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.inventory = (HERE / "ws6-05-ci-required-tests.txt").read_bytes()
        self.required = GATE.load_inventory(self.inventory)
        self.package = next(iter(self.required))
        self.test = sorted(self.required[self.package])[0]
        self.stream = []
        for package, names in self.required.items():
            self.stream.append(event(package, "start"))
            for name in sorted(names):
                self.stream.extend((event(package, "run", name), event(package, "pass", name)))
            self.stream.append(event(package, "pass"))

    def test_exact_original_stream_and_unrelated_package(self):
        extra = [event("example/other", "start"), event("example/other", "skip"),
                 json.dumps({"ImportPath": "example/build", "Action": "build-output"})]
        result = GATE.verify(self.required, self.stream + extra)
        self.assertEqual(sum(map(len, result.values())), 23)
        self.assertEqual(len(result), 2)

    def test_exact_inventory_refusals(self):
        first = self.inventory.splitlines()[1]
        for data in (self.inventory + first + b"\n",
                     self.inventory.replace(first + b"\n", b"", 1),
                     self.inventory.replace(first, b"example/unrelated TestFake", 1)):
            with self.subTest(data=data), self.assertRaises(ValueError):
                GATE.load_inventory(data)

    def test_missing_duplicate_order_unexpected_skip_fail(self):
        run = event(self.package, "run", self.test)
        passed = event(self.package, "pass", self.test)
        terminal = event(self.package, "pass")
        cases = {
            "missing": [row for row in self.stream if row != run],
            "duplicate-run": self.stream[:1] + [run] + self.stream[1:],
            "duplicate-pass": self.stream[:3] + [passed] + self.stream[3:],
            "pass-before-run": self.stream[:1] + [passed] + self.stream[1:],
            "early-package-pass": self.stream[:1] + [terminal] + self.stream[1:],
            "missing-package-pass": [row for row in self.stream if row != terminal],
            "duplicate-package-pass": self.stream + [terminal],
            "duplicate-package-start": self.stream[:1] + [event(self.package, "start")] + self.stream[1:],
            "unexpected-root": self.stream[:1] + [event(self.package, "run", "TestUnexpected")] + self.stream[1:],
            "unexpected-child": self.stream[:1] + [event(self.package, "run", self.test + "/other")] + self.stream[1:],
            "skip": self.stream[:1] + [event(self.package, "skip", self.test)] + self.stream[1:],
            "fail": self.stream[:1] + [event(self.package, "fail")] + self.stream[1:],
            "build-fail": self.stream + [json.dumps({"ImportPath": self.package, "Action": "build-fail"})],
            "duplicate-key": self.stream + ['{"Action":"skip","Action":"pass"}'],
            "invalid-json": self.stream + ["{"],
        }
        for label, rows in cases.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                GATE.verify(self.required, rows)


if __name__ == "__main__":
    unittest.main()
