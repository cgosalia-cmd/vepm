"""Package smoke tests."""

from importlib.metadata import version


def test_version_is_semver_like() -> None:
    parts = version("vepm").split(".")
    assert len(parts) == 3
    assert all(part.isdigit() for part in parts)
