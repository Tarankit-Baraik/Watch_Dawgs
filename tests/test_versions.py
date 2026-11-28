import pytest

from watch_dawgs.versions import VersionError, key_for, major, maven_key, pypi_key, semver_key


def assert_ordered(key, versions):
    keys = [key(v) for v in versions]
    for i in range(len(keys) - 1):
        assert keys[i] < keys[i + 1], f"{versions[i]!r} should sort before {versions[i + 1]!r}"
        assert not keys[i + 1] < keys[i]
    assert sorted(reversed(versions), key=key) == versions


# --- SemVer ---


def test_semver_spec_precedence():  # semver.org section 11 example, extended
    assert_ordered(
        semver_key,
        [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
            "10.0.0",
        ],
    )


def test_semver_build_metadata_and_v_prefix():
    assert semver_key("v1.2.3+build.5") == semver_key("1.2.3")
    assert semver_key("2.0.0+incompatible") == semver_key("2.0.0")


def test_go_pseudo_versions():
    assert_ordered(
        semver_key,
        [
            "v0.0.0-20191109021931-daa7c04131f5",
            "v0.0.0-20220314234659-1baeb1ce4c0b",
            "v0.0.1",
            "v0.1.0-0.20220101000000-abcdef123456",
            "v0.1.0",
        ],
    )


@pytest.mark.parametrize("bad", ["1.2", "01.2.3", "1.2.3.4", "latest", "", "1.2.3-"])
def test_semver_rejects_invalid(bad):
    with pytest.raises(VersionError):
        semver_key(bad)


# --- Maven: ordering suites from maven-artifact's ComparableVersionTest ---

MAVEN_QUALIFIERS = [
    "1-alpha2snapshot",
    "1-alpha2",
    "1-alpha-123",
    "1-beta-2",
    "1-beta123",
    "1-m2",
    "1-m11",
    "1-rc",
    "1-cr2",
    "1-rc123",
    "1-SNAPSHOT",
    "1",
    "1-sp",
    "1-sp2",
    "1-sp123",
    "1-abc",
    "1-def",
    "1-pom-1",
    "1-1-snapshot",
    "1-1",
    "1-2",
    "1-123",
]
MAVEN_NUMBERS = [
    "2.0",
    "2.0.a",
    "2-1",
    "2.0.2",
    "2.0.123",
    "2.1.0",
    "2.1-a",
    "2.1b",
    "2.1-c",
    "2.1-1",
    "2.1.0.1",
    "2.2",
    "2.123",
    "11.a2",
    "11.a11",
    "11.b2",
    "11.b11",
    "11.m2",
    "11.m11",
    "11",
    "11.a",
    "11b",
    "11c",
    "11m",
]


@pytest.mark.parametrize("order", [MAVEN_QUALIFIERS, MAVEN_NUMBERS], ids=["qualifiers", "numbers"])
def test_maven_ordering_suite(order):
    assert_ordered(maven_key, order)


@pytest.mark.parametrize(
    "a,b",
    [
        ("1", "1.0"),
        ("1", "1.0.0"),
        ("1.0", "1-0"),
        ("1", "1-ga"),
        ("1", "1.0-final"),
        ("1", "1-release"),
        ("1-rc", "1-cr"),
        ("1a1", "1-alpha-1"),
        ("1b2", "1-beta-2"),
        ("1m3", "1-milestone-3"),
        ("1.0.0-SNAPSHOT", "1-snapshot"),
        ("1.01", "1.1"),
        ("1.0-1", "1-1"),
        ("1X", "1x"),
    ],
)
def test_maven_equal(a, b):
    assert maven_key(a) == maven_key(b)


def test_maven_real_world_log4j_and_spring():
    assert_ordered(
        maven_key,
        ["2.0-alpha1", "2.0-beta9", "2.0-rc1", "2.0", "2.12.1", "2.12.2", "2.14.1", "2.15.0", "2.16.0", "2.17.1"],
    )
    assert_ordered(maven_key, ["5.3.17", "5.3.18", "5.3.18.RELEASE-1", "5.3.20"])
    assert maven_key("5.3.18.RELEASE") == maven_key("5.3.18")


# --- PEP 440 ---


def test_pypi_order_and_equality():
    assert_ordered(pypi_key, ["1.0.dev0", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1", "2!0.1"])
    assert pypi_key("1.0") == pypi_key("1.0.0")


def test_pypi_rejects_invalid():
    with pytest.raises(VersionError):
        pypi_key("not a version!")


# --- dispatch ---


def test_key_for_dispatch():
    assert key_for("npm", "SEMVER") is semver_key
    assert key_for("PyPI") is pypi_key
    assert key_for("Maven") is maven_key
    assert key_for("PyPI", "GIT") is None
    assert key_for("RubyGems") is None


def test_major():
    assert major("PyPI", "3.2.1") == (0, 3)
    assert major("Maven", "2.14.1") == 2
    assert major("npm", "4.17.21") == 4


def test_npm_coerces_partial_versions_like_node_semver():
    from watch_dawgs.versions import npm_key

    assert npm_key("13.0") == npm_key("13.0.0") and npm_key("v14") == npm_key("14.0.0")
    assert npm_key("13.0") < npm_key("13.0.1")
    assert key_for("npm") is npm_key and key_for("npm", "SEMVER") is semver_key  # SEMVER ranges stay strict
    with pytest.raises(VersionError):
        npm_key("13.x")
