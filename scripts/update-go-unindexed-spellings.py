#!/usr/bin/env python3
"""Regenerates the Go module spellings that the Go vulnerability index does not list.

Writes every Go package name of the OSV export that has an uppercase letter and whose exact
spelling is not in the index into crates/deps-core/src/osv/go_unindexed_spellings.rs, with the
date. An unchanged list leaves the file alone.
"""

import datetime
import io
import json
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

EXPORT_URL = "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip"
INDEX_URL = "https://vuln.go.dev/index/modules.json"
TARGET = (
    Path(__file__).resolve().parent.parent
    / "crates/deps-core/src/osv/go_unindexed_spellings.rs"
)
# Names are written into Rust string literals, so anything but a plain module path is refused.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/-]*")
ARRAY = re.compile(
    r"(pub\(super\) const SPELLINGS: &\[&str\] = &\[\n)(.*?)(\];\n)", re.DOTALL
)
DATE = re.compile(r"as of \d{4}-\d{2}-\d{2}")


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def collect(export, index):
    """Returns the unlisted names, sorted, and the ones refused as not being module paths."""
    listed = {module["path"] for module in json.loads(index)}
    names, refused = set(), set()
    with zipfile.ZipFile(io.BytesIO(export)) as archive:
        for member in archive.namelist():
            for affected in json.loads(archive.read(member)).get("affected", []):
                package = affected.get("package", {})
                name = package.get("name", "")
                if package.get("ecosystem") != "Go" or name == name.lower() or name in listed:
                    continue
                (names if NAME.fullmatch(name) else refused).add(name)
    return sorted(names), sorted(refused)


def rewrite(source, names, today):
    """Returns the new file content, or None when the list is unchanged."""
    array = ARRAY.search(source)
    if array is None or DATE.search(source) is None:
        sys.exit(f"the list or its date is not found in {TARGET}")
    previous = re.findall(r'"([^"]*)"', array[2])
    if not names or len(names) * 2 <= len(previous):
        sys.exit(f"refusing to replace {len(previous)} names with {len(names)}")
    if names == previous:
        return None
    entries = "".join(f'    "{name}",\n' for name in names)
    updated = source[: array.start(2)] + entries + source[array.end(2) :]
    return DATE.sub(f"as of {today}", updated, count=1)


def main():
    names, refused = collect(fetch(EXPORT_URL), fetch(INDEX_URL))
    for name in refused:
        print(f"skipped: {json.dumps(name)}")
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    updated = rewrite(TARGET.read_text(encoding="utf-8"), names, today)
    if updated is None:
        print(f"unchanged: {len(names)} names")
        return
    TARGET.write_text(updated, encoding="utf-8")
    print(f"written: {len(names)} names")


if __name__ == "__main__":
    main()
