# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Writes counts about the repository itself (test vectors, tests, synthetic kernel eras) to JSON.

Runs the unit tests once (``pytest -q``) and records the count and wall time, so the README's test
numbers come from a run rather than from memory.

Usage: python tools/repo_facts.py results/repo_facts.json
"""

import collections
import json
import lzma
import os
import platform
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))


def main() -> None:
    out = sys.argv[1]
    with lzma.open(
        os.path.join(ROOT, "tests", "vectors", "codec_vectors.json.xz"), "rt"
    ) as f:
        vectors = json.load(f)
    streams = {name: len(items) for name, items in vectors["streams"].items()}
    lzo_sources = [name for name in streams if "lzo" in name]

    sys.path.insert(0, os.path.join(ROOT, "tests"))
    import conftest  # noqa: F401  (puts the plugin directory on the volatility3.plugins path)
    import synthetic

    started = time.perf_counter()
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    seconds = round(time.perf_counter() - started, 1)
    summary = run.stdout.strip().splitlines()[-1]
    passed = int(re.search(r"(\d+) passed", summary).group(1))
    failed = re.search(r"(\d+) failed", summary)
    per_file = collections.Counter()
    collect = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "--collect-only",
            "-p",
            "no:cacheprovider",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    for line in collect.stdout.splitlines():
        if "::" in line:
            per_file[line.split("::")[0]] += 1

    facts = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "vector_pages": len(vectors["pages"]),
        "vector_streams_per_source": streams,
        "vector_streams_lzo": sum(streams[name] for name in lzo_sources),
        "vector_streams_total": sum(streams.values()),
        "synthetic_eras": sorted(synthetic.ERAS),
        "synthetic_era_count": len(synthetic.ERAS),
        "tests_passed": passed,
        "tests_failed": int(failed.group(1)) if failed else 0,
        "tests_seconds": seconds,
        "tests_per_file": dict(per_file),
        "pytest_summary": summary,
    }
    with open(out, "w") as handle:
        json.dump(facts, handle, indent=1)
    print(json.dumps(facts, indent=1))


if __name__ == "__main__":
    main()
