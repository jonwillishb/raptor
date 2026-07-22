"""Tests for core.sandbox.context filesystem-governability probe used to
decide where fake_home is materialised.

Regression coverage for the WSL2 /workspaces (v9fs) bug: a Landlock policy
cannot enforce write rules on 9p/NFS/CIFS/SMB/FUSE mounts, so a sandboxed
child gets EACCES creating its home under an output dir on such a fs. The
sandbox relocates fake_home to a host-tmp dir when _landlock_can_govern()
reports the output fs is ungovernable.
"""

from __future__ import annotations

import tempfile
from unittest.mock import patch

from core.sandbox.context import (
    _LANDLOCK_UNGOVERNABLE_FS_MAGIC,
    _landlock_can_govern,
    _statfs_f_type,
)

# statfs f_type magics (see linux/magic.h).
_V9FS_MAGIC = 0x01021997
_NFS_MAGIC = 0x6969
_FUSE_MAGIC = 0x65735546
_EXT4_MAGIC = 0xEF53
_TMPFS_MAGIC = 0x01021994
_OVERLAYFS_MAGIC = 0x794C7630


class TestDenylistContents:

    def test_v9fs_is_denied(self):
        # The exact fs that triggered the original WSL2 /workspaces bug.
        assert _V9FS_MAGIC in _LANDLOCK_UNGOVERNABLE_FS_MAGIC

    def test_network_and_fuse_filesystems_denied(self):
        for magic in (_NFS_MAGIC, _FUSE_MAGIC):
            assert magic in _LANDLOCK_UNGOVERNABLE_FS_MAGIC

    def test_local_filesystems_not_denied(self):
        # ext4 / tmpfs / overlayfs are governable and must NOT be relocated.
        for magic in (_EXT4_MAGIC, _TMPFS_MAGIC, _OVERLAYFS_MAGIC):
            assert magic not in _LANDLOCK_UNGOVERNABLE_FS_MAGIC


class TestLandlockCanGovern:

    def setup_method(self):
        _landlock_can_govern.cache_clear()

    def teardown_method(self):
        _landlock_can_govern.cache_clear()

    def _govern(self, path="/anything"):
        # Bypass the lru_cache so patched _statfs_f_type is honoured.
        return _landlock_can_govern.__wrapped__(path)

    def test_ungovernable_fs_returns_false(self):
        with patch("core.sandbox.context._statfs_f_type", return_value=_V9FS_MAGIC):
            assert self._govern() is False

    def test_governable_fs_returns_true(self):
        with patch("core.sandbox.context._statfs_f_type", return_value=_EXT4_MAGIC):
            assert self._govern() is True

    def test_probe_failure_fails_open(self):
        # None (statfs error / unknown) must fail OPEN → governable → True,
        # so we never relocate off a healthy disk on a probe glitch.
        with patch("core.sandbox.context._statfs_f_type", return_value=None):
            assert self._govern() is True

    def test_unknown_fs_magic_fails_open(self):
        with patch("core.sandbox.context._statfs_f_type", return_value=0xDEADBEEF):
            assert self._govern() is True


class TestStatfsProbe:
    """Light real-syscall coverage — no mounts assumed beyond the tempdir."""

    def test_tempdir_probe_returns_int_or_none(self):
        magic = _statfs_f_type(tempfile.gettempdir())
        assert magic is None or isinstance(magic, int)

    def test_missing_path_returns_none(self):
        assert _statfs_f_type("/nonexistent/path/should/not/resolve/xyzzy") is None

    def test_tempdir_is_governable(self):
        # The host tempdir is where fake_home relocates TO; it must read as
        # governable on any sane CI host (tmpfs/ext4/overlay), else the fix
        # would relocate into a dir it then can't use.
        assert _landlock_can_govern(tempfile.gettempdir()) is True
