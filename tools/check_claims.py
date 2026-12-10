# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Fails when a number in the documentation cannot be traced to a result file.

Every number in the given Markdown files must either appear in ``results/`` (JSON values, or
numbers inside result strings and text files) or be listed with a reason in
``tools/claims_allow.json`` (definitions such as page size, kernel versions, bit widths).
Numbers that are part of a word or a version (``lz4``, ``zram0``, ``x86_64``, ``2.28.2``,
``6.8.0-147``, dates) are not claims and are skipped.

A README number with N decimals matches a result rounded to N decimals; integers match exactly
(thousands separators allowed). Small integers (below 20) can match a result by coincidence, so
for them the check is weak; they are listed separately with ``-v``.

Usage::

    python tools/check_claims.py [FILE.md ...]     # default: README.md
"""

import argparse
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))

# A number not glued to a word, a path, a version or a date; "1.5x" is a claim, "lz4" is not.
NUMBER = re.compile(
    r"(?<![\w.\-/#:])(\d{1,3}(?:,\d{3})+|\d+)(\.\d+)?(?![A-Za-wyz0-9_\-/]|\.\d)"
)
URL = re.compile(r"https?://\S+")


def result_values():
    """Every number in results/: JSON numbers and numbers inside strings and text files."""
    values = set()

    def add_text(text):
        for match in re.finditer(r"-?\d+(?:\.\d+)?", text.replace(",", "")):
            values.add(float(match.group()))

    def walk(node):
        if isinstance(node, bool):
            return
        if isinstance(node, (int, float)):
            values.add(float(node))
        elif isinstance(node, str):
            add_text(node)
        elif isinstance(node, dict):
            for key, value in node.items():
                add_text(str(key))
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    files = sorted(glob.glob(os.path.join(ROOT, "results", "*")))
    for path in files:
        with open(path, encoding="utf-8") as handle:
            if path.endswith(".json"):
                walk(json.load(handle))
            else:
                add_text(handle.read())
    return values, files


def traced(text, decimals, values):
    number = float(text)
    if decimals:
        places = len(decimals) - 1
        return any(round(v, places) == number for v in values)
    return number in values


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("files", nargs="*", default=[os.path.join(ROOT, "README.md")])
    parser.add_argument(
        "-v", action="store_true", help="also list weakly traced small numbers"
    )
    args = parser.parse_args()

    values, files = result_values()
    with open(os.path.join(HERE, "claims_allow.json"), encoding="utf-8") as handle:
        allowed = json.load(handle)
    print(f"{len(files)} result files, {len(values)} distinct numbers")

    failures = weak = checked = 0
    for path in args.files:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        for number, line in enumerate(lines, 1):
            clean = URL.sub("", line)
            for match in NUMBER.finditer(clean):
                whole, decimals = match.group(1).replace(",", ""), match.group(2) or ""
                text = whole + decimals
                checked += 1
                if text in allowed:
                    continue
                if traced(text, decimals, values):
                    if not decimals and int(whole) < 20:
                        weak += 1
                        if args.v:
                            print(f"weak  {os.path.basename(path)}:{number}: {text}")
                    continue
                failures += 1
                print(
                    f"UNTRACED {os.path.basename(path)}:{number}: {text}   | {line.strip()[:100]}"
                )
    print(
        f"{checked} numbers checked, {failures} untraced, {weak} small numbers weakly traced"
    )
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
