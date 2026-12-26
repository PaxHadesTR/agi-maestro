"""Checkpoint security tests: safe relative path validation and safe restoration."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

# Ensure core is in path

from agi_maestro.checkpoint import safe_restore_checkpoint, validate_safe_relative_path, CheckpointSecurityError


def test_31_safe_relative_path_rejects_parent_traversal():
    """Case 31: Relative path validation rejects .. traversal."""
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path("../secret.py")
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path("sub/../../root.txt")


def test_32_safe_relative_path_rejects_posix_absolute():
    """Case 32: Relative path validation rejects / absolute path."""
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path("/etc/shadow")


def test_33_safe_relative_path_rejects_windows_drive_path():
    """Case 33: Relative path validation rejects C:\\ drive path."""
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path("C:\\Windows\\System32\\cmd.exe")


def test_34_safe_relative_path_rejects_unc_path():
    """Case 34: Relative path validation rejects UNC paths."""
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path(r"\\server\share\file.txt")


def test_35_safe_relative_path_rejects_device_path():
    """Case 35: Relative path validation rejects Windows device paths."""
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path(r"\\.\pipe\malicious")


def test_36_safe_relative_path_rejects_windows_reserved_names():
    """Case 36: Relative path validation rejects reserved names (CON, NUL, AUX)."""
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path("CON")
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path("sub/nul.txt")
    with pytest.raises(CheckpointSecurityError):
        validate_safe_relative_path("AUX")


def test_39_checkpoint_restoration_zero_partial_restore_on_tampering(tmp_path: Path):
    """Case 39: Restoration aborts safely with zero writes if any file is corrupt."""
    chk_dir = tmp_path / "chk_safe"
    files_dir = chk_dir / "files"
    files_dir.mkdir(parents=True)
    (files_dir / "f1.py").write_text("ok", encoding="utf-8")
    (files_dir / "f2.py").write_text("corrupted", encoding="utf-8")

    manifest = {
        "checkpoint_id": "CHK-SAFE",
        "exec_id": "EXEC-01",
        "finding_id": "F-01",
        "files": {
            "f1.py": hashlib.sha256(b"ok").hexdigest(),
            "f2.py": "0" * 64,  # Mismatched hash
        },
    }
    manifest_file = chk_dir / "checkpoint.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")

    worktree = tmp_path / "worktree"
    worktree.mkdir(parents=True)
    (worktree / "f1.py").write_text("original_worktree_f1", encoding="utf-8")

    with pytest.raises(CheckpointSecurityError):
        safe_restore_checkpoint(worktree, manifest_file)

    # Invariant: f1.py in worktree must remain untouched (zero partial restore)
    assert (worktree / "f1.py").read_text(encoding="utf-8") == "original_worktree_f1"


def test_40_quarantined_checkpoint_restoration_blocked(tmp_path: Path):
    """Case 40: Quarantined checkpoint cannot be restored."""
    manifest_file = tmp_path / "checkpoint.json"
    manifest_file.write_text(json.dumps({"checkpoint_id": "CHK-Q", "exec_id": "E1", "finding_id": "F1", "created_at": "2026-11-12T00:00:00Z", "files": {}}), encoding="utf-8")

    with pytest.raises(CheckpointSecurityError) as exc:
        safe_restore_checkpoint(tmp_path / "wt", manifest_file, status="QUARANTINED")
    assert "QUARANTINED" in str(exc.value)


def test_41_worktree_git_file_strictly_preserved(tmp_path: Path):
    """Case 41: .git file in worktree is never deleted or overwritten during restore."""
    chk_dir = tmp_path / "chk_git"
    files_dir = chk_dir / "files"
    files_dir.mkdir(parents=True)
    (files_dir / "app.py").write_text("print('app')", encoding="utf-8")
    manifest = {
        "checkpoint_id": "CHK-GIT",
        "exec_id": "EXEC-01",
        "finding_id": "F-01",
        "created_at": "2026-11-12T00:00:00Z",
        "files": {"app.py": hashlib.sha256(b"print('app')").hexdigest()},
    }
    manifest_file = chk_dir / "checkpoint.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")

    worktree = tmp_path / "wt_git"
    worktree.mkdir(parents=True)
    (worktree / ".git").write_text("gitdir: /fake/path\n", encoding="utf-8")
    (worktree / "app.py").write_text("old", encoding="utf-8")

    res = safe_restore_checkpoint(worktree, manifest_file)
    assert res["restored_files_count"] == 1
    # .git must remain intact
    assert (worktree / ".git").exists()
    assert (worktree / ".git").read_text(encoding="utf-8") == "gitdir: /fake/path\n"
