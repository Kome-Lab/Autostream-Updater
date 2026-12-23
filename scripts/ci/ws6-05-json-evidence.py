#!/usr/bin/env python3
"""Validate WS6-05 names in one existing uncached all-package Go JSON stream."""
import argparse
import hashlib
import json
import pathlib
import re
import sys


MODULE = "github.com/Kome-Lab/Autostream-Updater/"
TARGET_COUNTS = {
    MODULE + "internal/releasequalification/evidence": 22,
    MODULE + "tools/join-v3-feature-evidence": 1,
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON field")
        obj[key] = value
    return obj


def load_inventory(data):
    required = {package: set() for package in TARGET_COUNTS}
    for line in data.decode("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 2 or fields[0] not in required:
            raise ValueError("invalid WS6-05 package/name inventory")
        package, name = fields
        if not re.fullmatch(r"Test[A-Za-z0-9_]+(?:/[A-Za-z0-9_-]+)*", name):
            raise ValueError("invalid WS6-05 test name")
        if name in required[package]:
            raise ValueError("duplicate WS6-05 inventory name")
        required[package].add(name)
    if any(len(required[package]) != count for package, count in TARGET_COUNTS.items()):
        raise ValueError("WS6-05 inventory count differs")
    return required


def verify(required, events):
    stages = {package: "INITIAL" for package in required}
    seen = {package: {} for package in required}
    for line in events:
        if not line.strip():
            continue
        event = json.loads(line, object_pairs_hook=unique_object)
        if not isinstance(event, dict):
            raise ValueError("non-object Go JSON event")
        action = event.get("Action")
        if not isinstance(action, str):
            raise ValueError("missing action in Go JSON stream")
        package = event.get("Package")
        # Current Go JSON can also contain build-output/build-fail objects
        # identified by ImportPath. Do not treat these as test executions.
        import_path = event.get("ImportPath")
        if action == "build-fail" and isinstance(import_path, str) and import_path in required:
            raise ValueError("WS6-05 package build failed")
        if not isinstance(package, str):
            if action in {"build-output", "build-fail"} and isinstance(import_path, str):
                continue
            raise ValueError("missing package in Go test event")
        if package not in required:
            continue
        if action in {"skip", "fail", "build-fail"}:
            raise ValueError("WS6-05 skip or failure")
        test = event.get("Test")
        if test is None:
            if action == "start" and stages[package] == "INITIAL":
                stages[package] = "STARTED"
            elif action == "output" and stages[package] == "STARTED":
                pass
            elif action == "pass" and stages[package] == "STARTED":
                if seen[package] != {name: "PASS" for name in required[package]}:
                    raise ValueError("WS6-05 package completed before all exact tests passed")
                stages[package] = "PASS"
            else:
                raise ValueError("invalid WS6-05 package event order or action")
        else:
            if not isinstance(test, str) or test not in required[package]:
                raise ValueError("unexpected WS6-05 test name")
            if stages[package] != "STARTED":
                raise ValueError("named event outside active WS6-05 package execution")
            previous = seen[package].get(test)
            if action == "run" and previous is None:
                seen[package][test] = "RUN"
            elif action == "pass" and previous == "RUN":
                seen[package][test] = "PASS"
            elif action == "output" and previous == "RUN":
                pass
            else:
                raise ValueError("duplicate, out-of-order or unsupported WS6-05 test event")
    if any(stage != "PASS" for stage in stages.values()):
        raise ValueError("WS6-05 package completion missing")
    return {package: sorted(required[package]) for package in sorted(required)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("inventory")
    parser.add_argument("events")
    args = parser.parse_args()
    try:
        inventory = pathlib.Path(args.inventory).read_bytes()
        events = pathlib.Path(args.events).read_bytes()
        required = load_inventory(inventory)
        names = verify(required, events.splitlines())
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        print(f"WS6-05 original-stream qualification failed: {exc}", file=sys.stderr)
        return 1
    # The report binds the gate to the original file, not a filtered derivative.
    print(json.dumps({
        "schema": 1,
        "scope": "WS6-05 implementation regression only",
        "result": "PASS",
        "source_json_bytes": len(events),
        "source_json_sha256": digest(events),
        "inventory_sha256": digest(inventory),
        "named_run_pass_each_once": sum(map(len, names.values())),
        "package_start_pass_each_once": len(names),
        "skip_fail": 0,
        "packages": names,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
