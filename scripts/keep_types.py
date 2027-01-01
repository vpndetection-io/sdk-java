"""Writes the copy of the pinned spec the generator reads.

The pin itself stays byte-equal to the published spec. We omit account operations the client
does not offer. Each edit to a public member fails if the member moves or goes away.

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


def omit_account_operations(lines):
    """Keep the original API key and organization methods, without adding account management."""
    # The generator makes every operation a public method, even one the client does not call.
    # The two self operations would land in the same class as the existing API key methods.
    paths = re.compile(r"  /api/v1/iam/(?:apikeys/self|billing|delivery|usage)(?:/.*)?:")
    components = re.compile(r"    (?:Billing|Delivery|Usage)\w*:")
    for section, indent, pattern in (("paths:", 2, paths), ("components:", 4, components)):
        start = lines.index(section)
        stop = block(lines, start, 0)
        for i in reversed(range(start + 1, stop)):
            if pattern.fullmatch(lines[i]):
                del lines[i:block(lines, i, indent)]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        lines = f.read().split("\n")
    for schema, member in UNMARKED:
        unmark(lines, schema, member)
    omit_account_operations(lines)
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    main()
