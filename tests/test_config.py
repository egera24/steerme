"""Configuration: the hash, the strict schema and every named refusal (AC-E0-09)."""

from __future__ import annotations

import subprocess

import pytest

from steerme import config
from steerme.refusal import (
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
from conftest import CONFIG_DIR, make_config_repo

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
    assert [item.path for item in first.files] == ["autonomy.yaml", "policy.yaml", "projects.yaml", "verification-profiles.yaml"]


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


def test_missing_autonomy_file_refuses_and_names_it(tmp_path):
    """The matrix is data: without it the policy engine has no ceilings, so startup refuses."""
    repo = make_config_repo(tmp_path, GOOD)
    (repo / "config" / "autonomy.yaml").unlink()
    refusal = assert_refusal(CONFIG_FILE_MISSING, lambda: load(repo))
    assert "autonomy.yaml" in refusal.message


def test_unknown_key_inside_the_matrix_refuses_with_its_path(tmp_path):
    """The schema is recursive: a typo two levels down is named, not silently ignored."""
    real = (CONFIG_DIR / "autonomy.yaml").read_text(encoding="utf-8")
    broken = real.replace("A7:  {RSK0: none", "A7:  {RSK0: none, RSK9: L4")
    repo = make_config_repo(tmp_path, GOOD, autonomy_text=broken)
    refusal = assert_refusal(CONFIG_KEY_UNKNOWN, lambda: load(repo))
    assert "ceilings.A7" in refusal.message
    assert "RSK9" in refusal.message


def test_a_missing_cell_refuses(tmp_path):
    real = (CONFIG_DIR / "autonomy.yaml").read_text(encoding="utf-8")
    broken = real.replace("  A4:  {RSK0: L4, RSK1: L3, RSK2: none, RSK3: none, RSK4: none}",
                          "  A4:  {RSK0: L4, RSK1: L3, RSK2: none, RSK3: none}")
    repo = make_config_repo(tmp_path, GOOD, autonomy_text=broken)
    refusal = assert_refusal(CONFIG_KEY_MISSING, lambda: load(repo))
    assert "ceilings.A4" in refusal.message
    assert "RSK4" in refusal.message


def test_an_invented_level_refuses(tmp_path):
    real = (CONFIG_DIR / "autonomy.yaml").read_text(encoding="utf-8")
    broken = real.replace("A9:  {RSK0: none, RSK1: none, RSK2: none, RSK3: L1, RSK4: L0}",
                          "A9:  {RSK0: none, RSK1: none, RSK2: none, RSK3: L5, RSK4: L0}")
    repo = make_config_repo(tmp_path, GOOD, autonomy_text=broken)
    refusal = assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))
    assert "L5" in refusal.message


def test_a_matrix_change_changes_policy_version(tmp_path):
    """A change to the matrix is a policy change: the hash must move (AC-E0-11's stale path)."""
    real = (CONFIG_DIR / "autonomy.yaml").read_text(encoding="utf-8")
    tightened = real.replace("A5:  {RSK0: L4, RSK1: L3, RSK2: L2, RSK3: L1, RSK4: L0}",
                             "A5:  {RSK0: L4, RSK1: L2, RSK2: L2, RSK3: L1, RSK4: L0}")
    one = make_config_repo(tmp_path / "a", GOOD, autonomy_text=real)
    two = make_config_repo(tmp_path / "b", GOOD, autonomy_text=tightened)
    assert load(one).policy_version != load(two).policy_version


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
    assert refusal.message.startswith("config/")
    assert "is not tracked" in refusal.message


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
    (outside / "config" / "autonomy.yaml").write_text(
        (CONFIG_DIR / "autonomy.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (outside / "config" / "projects.yaml").write_text(
        (CONFIG_DIR / "projects.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (outside / "config" / "verification-profiles.yaml").write_text(
        (CONFIG_DIR / "verification-profiles.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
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


# --- projects.yaml (E1.1): a strict record per repository id -------------------------------

PROJECTS = """
schema_version: 1
projects:
  demo:
    mirror: demo.git
    remote: "C:/code/demo"
    visibility: public
    delivery_target: local_only
    test_paths:
      - "tests/**"
    known_failing: []
"""


def test_projects_yaml_is_required(tmp_path):
    repo = make_config_repo(tmp_path, GOOD)
    (repo / "config" / "projects.yaml").unlink()
    refusal = assert_refusal(CONFIG_FILE_MISSING, lambda: load(repo))
    assert "projects.yaml" in refusal.message


def test_projects_yaml_unknown_key_refuses(tmp_path):
    repo = make_config_repo(tmp_path, GOOD, projects_text=PROJECTS + "    delivery_stage: pr\n")
    refusal = assert_refusal(CONFIG_KEY_UNKNOWN, lambda: load(repo))
    assert "projects.yaml" in refusal.message
    assert "delivery_stage" in refusal.message


def test_projects_yaml_missing_key_refuses(tmp_path):
    broken = PROJECTS.replace('    visibility: public\n', "")
    repo = make_config_repo(tmp_path, GOOD, projects_text=broken)
    refusal = assert_refusal(CONFIG_KEY_MISSING, lambda: load(repo))
    assert "visibility" in refusal.message


def test_projects_yaml_value_vocabulary_is_checked(tmp_path):
    repo = make_config_repo(
        tmp_path, GOOD, projects_text=PROJECTS.replace("visibility: public", "visibility: secret")
    )
    refusal = assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))
    assert "visibility" in refusal.message


def test_projects_yaml_repo_id_must_be_a_slug(tmp_path):
    repo = make_config_repo(
        tmp_path, GOOD, projects_text=PROJECTS.replace("  demo:", '  "Demo Repo":')
    )
    refusal = assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))
    assert "pattern" in refusal.message


def test_projects_yaml_test_paths_must_be_strings(tmp_path):
    repo = make_config_repo(
        tmp_path, GOOD, projects_text=PROJECTS.replace('      - "tests/**"\n', "      - 7\n")
    )
    refusal = assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))
    assert "test_paths" in refusal.message


def test_projects_yaml_must_not_be_empty(tmp_path):
    repo = make_config_repo(tmp_path, GOOD, projects_text="schema_version: 1\nprojects: {}\n")
    refusal = assert_refusal(CONFIG_VALUE_INVALID, lambda: load(repo))
    assert "no entry" in refusal.message


def test_projects_yaml_changes_policy_version(tmp_path):
    one = make_config_repo(tmp_path / "a", GOOD)
    two = make_config_repo(
        tmp_path / "b", GOOD, projects_text=PROJECTS.replace("C:/code/demo", "C:/code/other")
    )
    assert load(one).policy_version != load(two).policy_version
