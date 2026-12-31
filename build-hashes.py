#!/usr/bin/env python3
"""Generate the offline hash set from signatures.json.

The plugin fetches signatures.json live on every scan. When that fetch
fails -- a GitHub outage, blocked egress, one timeout -- the plugin has
nothing to match on, and several checks used to read that as a clean
site. GTP Security 3.202.0 and 3.204.0 made them say so instead of
lying, which is correct but still means no detection.

This produces the offline fallback: a digest per signature, with no
signature in it. A hash is one way, so there is nothing to decode and
none of the webshell idiom that got v2.73.0's base64 approach flagged --
just hex strings and, in the plugin, a comparison loop. A security
plugin full of hex digests is unremarkable; GTP Security already ships
hash manifests for plugin integrity.

Matching works because the plugin does not need the plaintext: it takes
candidate tokens out of the file it is scanning, hashes those, and tests
membership. The scanned file supplies the plaintext. The token also
comes back with the finding, so an offline hit can still name what it
matched.

Only entries that are exact tokens can be hashed. The rest stay in the
feed as plain strings, and that split falls in the right place:

  hashable      39 shell filenames, 19 function names, 3 markers
  not hashable  $_POST[ , $_GET[ , $_REQUEST[] , $_FILES[ , \\x and one
                regex fragment -- strings that appear in every
                WordPress plugin written and would not trip a scanner,
                so leaving them in plain text costs nothing

Usage:
    python3 build-hashes.py            # write hashes.json
    python3 build-hashes.py --check    # verify hashes.json is current
"""

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
SOURCE = HERE / "signatures.json"
TARGET = HERE / "hashes.json"

# A function name and its opening bracket, e.g. "base64_decode(".
TOKEN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\($")
# A bare filename, e.g. "c99.php".
FILENAME = re.compile(r"^[A-Za-z0-9._\-]+\.[A-Za-z0-9.]+$")


def digest(value: str) -> str:
    """One entry's hash. Lowercased so matching is case-insensitive, which
    is what the plaintext path does with stripos()."""
    return hashlib.sha256(value.lower().encode("utf-8")).hexdigest()


def classify(entry: str) -> str:
    if TOKEN.match(entry):
        return "token"
    if FILENAME.match(entry):
        return "filename"
    return "pattern"


def build() -> dict:
    doc = json.loads(SOURCE.read_text())
    groups = doc["signatures"]

    out = {
        "schema": 1,
        "algo": "sha256",
        "built_from": doc.get("updated", ""),
        "notes": (
            "Digests of the exact-token entries in signatures.json, for use when "
            "that file cannot be fetched. No signature appears here and nothing "
            "here can be decoded back into one. The plugin hashes candidate tokens "
            "out of the file it is scanning and tests membership, so it never needs "
            "the plaintext. Entries that are substrings rather than whole tokens are "
            "deliberately absent: see build-hashes.py."
        ),
        "hashes": {},
        "counts": {},
    }

    for group, entries in groups.items():
        hashable = [e for e in entries if classify(e) in ("token", "filename")]
        skipped = [e for e in entries if classify(e) == "pattern"]

        out["hashes"][group] = sorted(digest(e) for e in hashable)
        out["counts"][group] = {
            "hashed": len(hashable),
            "not_hashable": len(skipped),
        }

    return out


def main() -> int:
    built = build()
    rendered = json.dumps(built, indent=2, sort_keys=True) + "\n"

    if "--check" in sys.argv:
        if not TARGET.exists():
            print("hashes.json is missing - run build-hashes.py", file=sys.stderr)
            return 1
        if TARGET.read_text() != rendered:
            print("hashes.json is out of date - re-run build-hashes.py", file=sys.stderr)
            return 1
        print("hashes.json is current")
        return 0

    TARGET.write_text(rendered)

    total_hashed = sum(c["hashed"] for c in built["counts"].values())
    total_skipped = sum(c["not_hashable"] for c in built["counts"].values())
    print(f"wrote {TARGET.name}: {total_hashed} hashed, {total_skipped} left as plain patterns")
    for group, counts in sorted(built["counts"].items()):
        print(f"  {group}: {counts['hashed']} hashed, {counts['not_hashable']} not hashable")

    # The file must not contain anything it is meant to keep out.
    body = TARGET.read_text()
    for group, entries in json.loads(SOURCE.read_text())["signatures"].items():
        for entry in entries:
            if classify(entry) in ("token", "filename") and entry.lower() in body.lower():
                print(f"REFUSING: {entry!r} appears in the output verbatim", file=sys.stderr)
                return 1
    print("checked: no signature appears in the output")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
