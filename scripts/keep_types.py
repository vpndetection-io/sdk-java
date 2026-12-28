"""Writes the copy of the pinned spec the generator reads, with the edits that keep a public member.

The pin itself stays byte-equal to the published spec. Each edit targets one member of one schema
and fails when it matches nothing, so a spec that drops or moves the member stops the generation
rather than leaving a dead edit behind.

Usage: keep_types.py <pinned spec> <edited copy>
"""

import re
import sys

# Members the spec marks `deprecated` that stay unmarked until the major that drops them: the
# generator writes @Deprecated on a marked one's accessors, which fails the build of a caller who
# treats warnings as errors.
UNMARKED = [
    ("LookupResponse", "cap_reached"),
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
        sys.exit("keep_types: the spec has no components.schemas")
    at = find(lines, schemas + 1, block(lines, schemas, 2), r"    " + re.escape(schema) + r":")
    if at is None:
        sys.exit(f"keep_types: no schema {schema}")
    props = find(lines, at + 1, block(lines, at, 4), r"      properties:")
    if props is None:
        sys.exit(f"keep_types: {schema} has no properties")
    prop = find(lines, props + 1, block(lines, props, 6), r"        " + re.escape(member) + r":")
    if prop is None:
        sys.exit(f"keep_types: {schema} has no {member}")
    return at, prop


def unmark(lines, schema, member):
    _, prop = member_at(lines, schema, member)
    mark = find(lines, prop + 1, block(lines, prop, 8), r"          deprecated: true")
    if mark is None:
        sys.exit(f"keep_types: {schema}.{member} is no longer deprecated; drop its edit")
    del lines[mark]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        lines = f.read().split("\n")
    for schema, member in UNMARKED:
        unmark(lines, schema, member)
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    main()
