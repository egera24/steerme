"""Configuration: the hash, the strict schema and every named refusal (AC-E0-09)."""

from __future__ import annotations

import subprocess

import pytest

from autonomus import config
from autonomus.refusal import (
    CONFIG_FILE_MISSING,
    CONFIG_KEY_MISSING,
    CONFIG_KEY_UNKNOWN,
    CONFIG_NOT_VERSIONED,
    CONFIG_PARSE_ERROR,
    CONFIG_SCHEMA_INVALID,
    CONFIG_UNKNOWN_FILE,
    CONFIG_UNTRACKED_FILE,
    CONFIG_VALUE_INVALID,
    Refusal,
)
from conftest import make_config_repo

GOOD = "schema_version: 1\nmax_concurrent_tasks: 1\n"


def load(repo):
    return config.load(repo / "config", repo_root=repo)


def assert_refusal(code: str, call) -> Refusal:
    with pytest.raises(Refusal) as caught:
        call()
    assert caught.value.code == code, caught.value.render()
    return caught.value


def test_good_config_has_a_stable_policy_version(tmp_path):
    repo = make_config_repo(tmp_path, GOOD)
    first = load(repo)
    second = load(repo)
    assert first.policy_version == second.policy_version
    assert len(first.policy_version) == 16
    assert all(character in "0123456789abcdef" for character in first.policy_version)
    assert [item.path for item in first.files] == ["policy.yaml"]


def test_comments_and_reformatting_do_not_change_policy_version(tmp_path):
    plain = make_config_repo(tmp_path / "a", GOOD)
    commented = make_config_repo(
        tmp_path / "b",
        "# a comment\nschema_version:   1   # trailing\nmax_concurrent_tasks: 1\n",
    )
    assert load(plain).policy_version == load(commented).policy_version


def test_a_semantic_change_changes_policy_version(tmp_path):
    one = make_config_repo(tmp_path / "a", GOOD)
    two = make_config_repo(tmp_path / "b", "schema_version: 1\nmax_concurrent_tasks: 2\n")
    assert load(one).policy_version != load(two).policy_version


def test_unknown_key_refuses_and_names_it(tmp_path):
    repo = make_config_repo(tmp_path, GOOD + "max_concurent_tasks: 1\n")
    refusal = assert_refusal(CONFIG_KEY_UNKNOWN, lambda: load(repo))
    assert "max_concurent_tasks" in refusal.message
    assert refusal.message.startswith("policy.yaml:")


def test_missing_key_refuses(tmp_path):
    repo = make_config_repo(tmp_path, "schema_version: 1\n")
    refusal = assert_refusal(CONFIG_KEY_MISSING, lambda: load(repo))
    assert "max_concurrent_tasks" in refusal.message


def test_wrong_type_refuses(tmp_path):
    repo = make_config_repo(tmp_path, "schema_version: 1\nmax_concurrent_tasks: one\n")
    assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))


def test_out_of_range_refuses(tmp_path):
    repo = make_config_repo(tmp_path, "schema_version: 1\nmax_concurrent_tasks: 9\n")
    assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))


def test_unknown_schema_version_refuses(tmp_path):
    repo = make_config_repo(tmp_path, "schema_version: 2\nmax_concurrent_tasks: 1\n")
    assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))


def test_missing_file_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD)
    (repo / "config" / "policy.yaml").unlink()
    assert_refusal(CONFIG_FILE_MISSING, lambda: load(repo))


def test_missing_directory_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD)
    assert_refusal(CONFIG_FILE_MISSING, lambda: config.load(repo / "config" / "nope", repo_root=repo))


def test_empty_directory_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD)
    (repo / "config" / "policy.yaml").unlink()
    refusal = assert_refusal(CONFIG_FILE_MISSING, lambda: load(repo))
    assert "policy.yaml" in refusal.message


def test_untracked_config_file_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD, tracked=False)
    refusal = assert_refusal(CONFIG_UNTRACKED_FILE, lambda: load(repo))
    assert "config/policy.yaml" in refusal.message


def test_unknown_file_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD, extra={"lanes.yaml": "lanes: []\n"})
    refusal = assert_refusal(CONFIG_UNKNOWN_FILE, lambda: load(repo))
    assert "lanes.yaml" in refusal.message


def test_non_yaml_file_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD)
    (repo / "config" / "notes.txt").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "config"], check=True, capture_output=True)
    assert_refusal(CONFIG_UNKNOWN_FILE, lambda: load(repo))


def test_not_a_git_repository_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD, git=False)
    assert_refusal(CONFIG_NOT_VERSIONED, lambda: load(repo))


def test_a_config_directory_outside_the_platform_repo_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD)
    outside = tmp_path / "elsewhere"
    (outside / "config").mkdir(parents=True)
    (outside / "config" / "policy.yaml").write_text(GOOD, encoding="utf-8")
    assert_refusal(
        CONFIG_NOT_VERSIONED,
        lambda: config.load(outside / "config", repo_root=repo),
    )


def test_parse_error_refuses(tmp_path):
    repo = make_config_repo(tmp_path, "schema_version: [1\n")
    refusal = assert_refusal(CONFIG_PARSE_ERROR, lambda: load(repo))
    assert "policy.yaml" in refusal.message


def test_duplicate_key_refuses(tmp_path):
    repo = make_config_repo(
        tmp_path, "schema_version: 1\nmax_concurrent_tasks: 1\nmax_concurrent_tasks: 2\n"
    )
    assert_refusal(CONFIG_PARSE_ERROR, lambda: load(repo))


def test_document_must_be_a_mapping(tmp_path):
    repo = make_config_repo(tmp_path, "- one\n- two\n")
    assert_refusal(CONFIG_SCHEMA_INVALID, lambda: load(repo))


def test_empty_document_refuses(tmp_path):
    repo = make_config_repo(tmp_path, "")
    assert_refusal(CONFIG_SCHEMA_INVALID, lambda: load(repo))


def test_floats_have_no_canonical_form(tmp_path):
    repo = make_config_repo(tmp_path, "schema_version: 1\nmax_concurrent_tasks: 1.0\n")
    assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))
