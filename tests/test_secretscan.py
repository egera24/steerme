"""AC-E0-15: the secret-pattern scan over the tracked repository and the artifact directory."""

from __future__ import annotations

from pathlib import Path

from autonomus import secretscan
from autonomus.paths import repo_root


def test_the_tracked_repository_is_clean():
    findings = secretscan.scan_tree(repo_root())
    assert findings == [], [finding.render() for finding in findings]


def test_the_artifact_directory_is_clean(tmp_path: Path, aut_home: Path):
    """The artifacts are the other half of AC-E0-15: no credential in what the platform wrote."""
    directory = aut_home / "artifacts"
    directory.mkdir(parents=True)
    (directory / "aa").mkdir()
    (directory / "aa" / "sample").write_text('{"task": "T-000001"}\n', encoding="utf-8")
    assert secretscan.scan_directory(directory) == []


def test_a_secret_shaped_value_is_found_and_redacted(tmp_path: Path):
    """The scan is proved positive: an assembled provider prefix is caught, and the excerpt hides it."""
    fake = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
    target = tmp_path / "leak.txt"
    target.write_text(f"aws_access_key_id = {fake}\n", encoding="utf-8")
    findings = secretscan.scan_file(target, root=tmp_path)
    assert [finding.pattern for finding in findings] == ["aws-access-key-id"]
    assert "…" in findings[0].excerpt
    assert fake not in findings[0].render()


def test_an_assigned_secret_and_a_private_key_are_found(tmp_path: Path):
    target = tmp_path / "leak.env"
    # Assembled at run time: a literal here would be a finding in the repository itself.
    target.write_text(
        "api" + '_key = "' + "0123456789abcdef0123" + '"\n'
        + "-----BEGIN " + "PRIVATE KEY" + "-----\n",
        encoding="utf-8",
    )
    names = [finding.pattern for finding in secretscan.scan_file(target, root=tmp_path)]
    assert names == ["assigned-secret", "private-key-block"]
