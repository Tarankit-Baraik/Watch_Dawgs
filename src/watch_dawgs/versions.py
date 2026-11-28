"""Ecosystem version comparators.

Each comparator maps a version string to a sortable key and raises VersionError when the
string is not valid for its ecosystem. Callers count those failures; they never guess.
"""

import re
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version


class VersionError(ValueError):
    """Version string is not valid for its ecosystem."""


# --- SemVer 2.0: npm, Go (incl. pseudo-versions) and OSV ranges of type SEMVER ---

_SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def semver_key(v: str) -> tuple:
    m = _SEMVER.match(v.strip())
    if not m:
        raise VersionError(f"invalid semver: {v!r}")
    major, minor, patch, pre = m.groups()
    core = (int(major), int(minor), int(patch))
    if pre is None:
        return (*core, 1, ())  # a release sorts after all of its prereleases
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (*core, 0, ids)


# --- PEP 440: PyPI ---


def pypi_key(v: str) -> Version:
    try:
        return Version(v)
    except InvalidVersion as e:
        raise VersionError(f"invalid PEP 440 version: {v!r}") from e


# --- Maven ComparableVersion semantics (maven-artifact 3.8+, incl. MNG-6964) ---
# Items: int, str (aliased qualifier) or list (a "-" sub-list).

_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_RELEASE = str(_QUALIFIERS.index(""))


def _qualifier(s: str) -> str:
    # Known qualifiers sort by index; unknown ones after all known, lexically.
    return str(_QUALIFIERS.index(s)) if s in _QUALIFIERS else f"{len(_QUALIFIERS)}-{s}"


def _string_item(s: str, followed_by_digit: bool) -> str:
    if followed_by_digit and len(s) == 1:
        s = {"a": "alpha", "b": "beta", "m": "milestone"}.get(s, s)
    return _ALIASES.get(s, s)


def _is_null(item) -> bool:
    if isinstance(item, int):
        return item == 0
    return len(item) == 0  # "" or []


def _strcmp(a: str, b: str) -> int:
    return (a > b) - (a < b)


def _cmp(a, b) -> int:
    """Compare item a with item b (b may be None, meaning 'nothing here')."""
    if isinstance(a, int):
        if b is None:
            return 0 if a == 0 else 1
        if isinstance(b, int):
            return (a > b) - (a < b)
        return 1  # number > qualifier, number > sub-list
    if isinstance(a, str):
        if b is None:
            return _strcmp(_qualifier(a), _RELEASE)
        if isinstance(b, int):
            return -1
        if isinstance(b, str):
            return _strcmp(_qualifier(a), _qualifier(b))
        return -1  # qualifier < sub-list
    if b is None:
        for item in a:
            if r := _cmp(item, None):
                return r
        return 0
    if isinstance(b, int):
        return -1
    if isinstance(b, str):
        return 1
    for i in range(max(len(a), len(b))):
        left = a[i] if i < len(a) else None
        right = b[i] if i < len(b) else None
        r = -_cmp(right, left) if left is None else _cmp(left, right)
        if r:
            return r
    return 0


def _normalize(lst: list) -> None:
    # Drop trailing null items (0, "", []), looking past non-null sub-lists.
    i = len(lst) - 1
    while i >= 0:
        if _is_null(lst[i]):
            del lst[i]
        elif not isinstance(lst[i], list):
            break
        i -= 1


def _maven_parse(v: str) -> list:
    v = v.strip().lower()
    if not v:
        raise VersionError("empty Maven version")
    root = cur = []
    stack = [root]

    def push() -> list:
        new: list = []
        cur.append(new)
        stack.append(new)
        return new

    is_digit, start = False, 0
    for i, c in enumerate(v):
        digit = "0" <= c <= "9"
        if c in ".-":
            cur.append(0 if i == start else (int(v[start:i]) if is_digit else _string_item(v[start:i], False)))
            start = i + 1
            if c == "-":
                cur = push()
        elif digit:
            if not is_digit and i > start:
                if cur:  # treat ".X1" like "-X1"
                    cur = push()
                cur.append(_string_item(v[start:i], True))
                start = i
                cur = push()
            is_digit = True
        else:
            if is_digit and i > start:
                cur.append(int(v[start:i]))
                start = i
                cur = push()
            is_digit = False
    if len(v) > start:
        if not is_digit and cur:
            cur = push()
        cur.append(int(v[start:]) if is_digit else _string_item(v[start:], False))
    for lst in reversed(stack):
        _normalize(lst)
    return root


_MAVEN_KEY = cmp_to_key(_cmp)


def maven_key(v: str):
    return _MAVEN_KEY(_maven_parse(v))


# --- Dispatch ---

_PARTIAL = re.compile(r"^v?(\d+)(?:\.(\d+))?$")


def npm_key(v: str) -> tuple:
    """SemVer, plus node-semver coercion of partial versions ("13.0" -> 13.0.0) seen in npm ECOSYSTEM ranges."""
    try:
        return semver_key(v)
    except VersionError:
        m = _PARTIAL.match(v.strip())
        if not m:
            raise
        return semver_key(f"{m.group(1)}.{m.group(2) or 0}.0")


_ECOSYSTEM_KEYS = {"PyPI": pypi_key, "Maven": maven_key, "npm": npm_key, "Go": semver_key}


def key_for(ecosystem: str, range_type: str = "ECOSYSTEM"):
    """Comparator for an OSV range type within an ecosystem, or None if unsupported."""
    if range_type == "SEMVER":
        return semver_key
    if range_type == "ECOSYSTEM":
        return _ECOSYSTEM_KEYS.get(ecosystem)
    return None  # GIT ranges need commit data an SBOM does not carry


def major(ecosystem: str, v: str):
    """Leading release component, used to flag major-version jumps."""
    if ecosystem == "PyPI":
        parsed = pypi_key(v)
        return (parsed.epoch, parsed.release[0])
    if ecosystem == "Maven":
        items = _maven_parse(v)
        return items[0] if items and isinstance(items[0], int) else 0
    return semver_key(v)[0]
