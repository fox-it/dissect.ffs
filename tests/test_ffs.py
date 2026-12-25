from __future__ import annotations

import datetime
import gzip
import hashlib
import stat
from io import BytesIO
from typing import TYPE_CHECKING, BinaryIO
from unittest.mock import call, patch

import pytest

from dissect.ffs.c_ffs import c_ffs
from dissect.ffs.ffs import FFS, INode
from tests._utils import absolute_path

if TYPE_CHECKING:
    from logging import Logger


def test_ffs(ffs_bin: BinaryIO) -> None:
    ffs = FFS(ffs_bin)

    assert ffs.version == 2
    assert ffs.block_size == 32 * 1024

    root = ffs.root
    assert root.type == stat.S_IFDIR
    assert root.is_dir()
    assert root.atime == datetime.datetime(2022, 4, 22, 14, 15, 14, tzinfo=datetime.timezone.utc)
    assert root.atime_ns == 1650636914000000000
    assert list(root.listdir().keys()) == [".", "..", ".snap", "test_file", "test_dir"]

    test_file = ffs.get("test_file")
    assert test_file.nblocks == 8
    assert test_file.open().read() == b"test contents\n"

    test_dir = ffs.get("test_dir")
    assert test_dir.nblocks == 8


def test_ffs_big_endian(ffs_big_endian_bin: BinaryIO) -> None:
    """Test a filesystem with the byte order of SPARC systems, which tests/_tools/make_big_endian.sh creates."""
    ffs = FFS(ffs_big_endian_bin)

    assert ffs.version == 1
    assert not ffs.is_solaris
    assert ffs.block_size == 8192
    assert ffs.fragment_size == 1024

    assert set(ffs.root.listdir()) == {".", "..", "dir", "file", "long", "short"}
    file = ffs.get("file")
    assert file.is_file()
    assert file.mode == 0o100644
    assert file.nlink == 1
    assert file.mtime == datetime.datetime(2026, 12, 25, 11, 14, 1, tzinfo=datetime.timezone.utc)
    assert file.open().read() == b"small file\n"

    large = b"".join(i.to_bytes(4, "big") * 256 for i in range(120))
    assert ffs.get("dir/large").size == len(large)
    assert ffs.get("dir/large").open().read() == large

    assert ffs.get("short").link == "dir/large"
    assert ffs.get("long").link == "dir/" + "./" * 60 + "large"
    assert ffs.get("long").link_inode.open().read() == large


def test_ffs_solaris(ufs_solaris_bin: BinaryIO) -> None:
    """Test a filesystem of Solaris 10, which tests/_tools/make_solaris.sh creates."""
    ffs = FFS(ufs_solaris_bin)

    assert ffs.version == 1
    assert ffs.is_solaris
    assert ffs.block_size == 8192
    assert ffs.fragment_size == 1024

    # The entries of a directory do not have a type, so that comes from the inodes
    assert {name: node.type for name, node in ffs.root.listdir().items()} == {
        ".": stat.S_IFDIR,
        "..": stat.S_IFDIR,
        "dev": stat.S_IFBLK,
        "dir": stat.S_IFDIR,
        "fifo": stat.S_IFIFO,
        "file": stat.S_IFREG,
        "hard": stat.S_IFREG,
        "long": stat.S_IFLNK,
        "lost+found": stat.S_IFDIR,
        "many": stat.S_IFDIR,
        "owner": stat.S_IFREG,
        "short": stat.S_IFLNK,
        "sparse": stat.S_IFREG,
    }
    assert set(ffs.get("many").listdir()) == {".", "..", *(f"file{i:02}" for i in range(100) if i // 10 != 5)}

    file = ffs.get("file")
    assert file.inum == ffs.get("hard").inum
    assert file.mode == 0o100644
    assert file.nlink == 2
    assert (file.uid, file.gid) == (0, 0)
    assert file.mtime == datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
    assert file.open().read() == b"small file\n"

    owner = ffs.get("owner")
    assert owner.mode == 0o104711
    assert (owner.uid, owner.gid) == (70000, 80000)
    # This time has microseconds
    assert owner.mtime_ns == 1798205819044713000

    assert ffs.get("short").link == "dir/large"
    assert ffs.get("long").link == "dir/" + "./" * 60 + "large"
    assert ffs.get("long").link_inode.inum == ffs.get("dir/large").inum


@pytest.mark.parametrize(
    ("path", "size", "digest"),
    [
        ("dir/large", 122880, "e0278940ec7805c9201b63055ca40d3eec1f5367"),
        ("sparse", 17408004, "b779664daf1374b1766b0a8f86be31ba03dd501d"),
        ("many/file99", 3, "dab7d88b5580b7e27bc7d015955a1f2684a392b3"),
    ],
)
def test_ffs_solaris_digest(ufs_solaris_bin: BinaryIO, path: str, size: int, digest: str) -> None:
    """Test files with indirect blocks and without some of their blocks, with the checksums that Solaris gives."""
    file = FFS(ufs_solaris_bin).get(path)
    assert file.size == size
    assert hashlib.sha1(file.open().read()).hexdigest() == digest


@pytest.mark.parametrize(
    "image_file",
    [
        absolute_path("_data/ffs_symlink_test1.bin.gz"),
        absolute_path("_data/ffs_symlink_test2.bin.gz"),
        absolute_path("_data/ffs_symlink_test3.bin.gz"),
    ],
)
def test_symlinks(image_file: str) -> None:
    path = "/path/to/dir/with/file.ext"
    expect = b"resolved!\n"

    def resolve(node: INode) -> INode:
        while node.type == stat.S_IFLNK:
            node = node.link_inode
        return node

    with gzip.open(image_file, "rb") as disk:
        node = FFS(disk).get(path)
        assert node.nblocks == 0
        assert resolve(node).open().read() == expect


@patch("dissect.ffs.ffs.INode.open", return_value=BytesIO(b"\x00" * 16))
@patch("dissect.ffs.ffs.log", create=True, return_value=None)
@patch("dissect.ffs.ffs.FFS")
def test_infinite_loop_protection(FFS: FFS, log: Logger, *args) -> None:
    FFS._direct_type = c_ffs.direct
    inode = INode(FFS, 1, filetype=stat.S_IFDIR)
    inode.size = 16
    for _ in inode.iterdir():
        pass
    assert call.critical("Zero-length directory entry in %s (offset 0x%x)", inode, 0) in log.mock_calls
