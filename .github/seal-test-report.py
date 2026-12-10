#!/usr/bin/env python3
"""Print a per-module surefire summary and every skipped test with its reason.

Added for the sealed build so the test totals and the skip report are the last
lines of the CI log.
"""
import glob
import os
import sys
import xml.etree.ElementTree as ET

totals = {}
skipped = []
failed = []
for path in sorted(glob.glob("**/target/surefire-reports/TEST-*.xml", recursive=True)):
    module = path.split("/target/surefire-reports/")[0]
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        print("unparseable report %s: %s" % (path, exc))
        continue
    t = totals.setdefault(module, [0, 0, 0, 0])
    t[0] += int(root.get("tests", 0))
    t[1] += int(root.get("failures", 0))
    t[2] += int(root.get("errors", 0))
    t[3] += int(root.get("skipped", 0))
    for case in root.iter("testcase"):
        name = "%s.%s" % (case.get("classname"), case.get("name"))
        sk = case.find("skipped")
        if sk is not None:
            reason = (sk.get("message") or (sk.text or "").strip() or "no message (@Disabled/@Ignore/assumption)")
            skipped.append((name, " ".join(reason.split())[:200]))
        for tag in ("failure", "error"):
            if case.find(tag) is not None:
                failed.append(name)

print("=" * 72)
print("SEAL TEST SUMMARY (surefire XML)")
print("%-70s %6s %5s %5s %5s %6s" % ("module", "tests", "fail", "err", "skip", "passed"))
grand = [0, 0, 0, 0]
for module, (n, f, e, s) in sorted(totals.items()):
    print("%-70s %6d %5d %5d %5d %6d" % (module[-70:], n, f, e, s, n - f - e - s))
    grand = [a + b for a, b in zip(grand, (n, f, e, s))]
n, f, e, s = grand
print("TOTAL: tests=%d failures=%d errors=%d skipped=%d passed=%d" % (n, f, e, s, n - f - e - s))
for name in failed:
    print("FAILED: %s" % name)
print("SKIPPED TESTS (%d):" % len(skipped))
for name, reason in skipped:
    print("SKIPPED: %s -- %s" % (name, reason))
print("=" * 72)
sys.exit(0 if not os.environ.get("SEAL_REQUIRE_REPORTS") or totals else 1)
