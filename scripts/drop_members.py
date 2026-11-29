"""Writes the copy of the pinned spec the generator reads, without the members this major dropped.

The pin itself stays byte-equal to the published spec. Each edit targets one member of one schema
and fails when it matches nothing, so a spec that drops the member itself stops the generation
rather than leaving a dead edit behind.

Usage: drop_members.py <pinned spec> <edited copy>
"""

import re
import sys

# vpn.method, which the spec still declares (deprecated) so a client typed against it keeps compiling.
# The API has answered no plan with it since 2026-10-20, so the typed model, its mapping and its docs
# lose it in 7.0.0.
DROPPED = [
    ("VpnDetail", "method"),
]


def block(lines, start, indent):
    """The index past the last line of the block opened at `start`, whose children sit deeper than `indent`."""
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
            break
        end += 1
    return end


def find(lines, lo, hi, pattern):
    for i in range(lo, hi):
        if re.fullmatch(pattern, lines[i]):
            return i
    return None


def member_at(lines, schema, member):
    """The schema's start and the index of the line opening its property `member`."""
    schemas = find(lines, 0, len(lines), r"  schemas:")
    if schemas is None:
        sys.exit("drop_members: the spec has no components.schemas")
    at = find(lines, schemas + 1, block(lines, schemas, 2), r"    " + re.escape(schema) + r":")
    if at is None:
        sys.exit(f"drop_members: no schema {schema}")
    props = find(lines, at + 1, block(lines, at, 4), r"      properties:")
    if props is None:
        sys.exit(f"drop_members: {schema} has no properties")
    prop = find(lines, props + 1, block(lines, props, 6), r"        " + re.escape(member) + r":")
    if prop is None:
        sys.exit(f"drop_members: {schema} has no {member}")
    return at, prop


def drop_member(lines, schema, member):
    at, prop = member_at(lines, schema, member)
    end = block(lines, at, 4)
    if find(lines, at + 1, end, r"        - " + re.escape(member)) is not None:
        sys.exit(f"drop_members: {schema}.{member} is required; the generator's copy cannot drop it")
    del lines[prop:block(lines, prop, 8)]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        lines = f.read().split("\n")
    for schema, member in DROPPED:
        drop_member(lines, schema, member)
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    main()
