# Reference: https://github.com/illumos/illumos-gate/tree/e9ca1bbb26cad8329c3ee8858b7c5482600f15e8/usr/src/uts/common/sys/fs
#
# Solaris still uses the inodes and directories of 4.2BSD, with a few additions. The superblock and the cylinder groups
# are the same as the ones of UFS1 in c_ffs.py, for all fields that are needed to read files.

from __future__ import annotations

from dissect.cstruct import cstruct

ufs_def = """
#define MTB_UFS_MAGIC   0xdecade        /* magic number of filesystems that can be larger than 1 TB */

#define UID_LONG        65535           /* the user id does not fit in 16 bits */
#define GID_LONG        65535           /* the group id does not fit in 16 bits */

#define NDADDR          12              /* direct addresses in inode */
#define NIADDR          3               /* indirect addresses in inode */

typedef int32_t daddr32_t;

struct timeval32 {
    int32_t     tv_sec;
    int32_t     tv_usec;
};

struct icommon {
    uint16_t    ic_smode;               /*   0: mode and type of file */
    int16_t     ic_nlink;               /*   2: number of links to file */
    uint16_t    ic_suid;                /*   4: owner's user id */
    uint16_t    ic_sgid;                /*   6: owner's group id */
    uint64_t    ic_lsize;               /*   8: number of bytes in file */
    struct timeval32 ic_atime;          /*  16: time last accessed */
    struct timeval32 ic_mtime;          /*  24: time last modified */
    struct timeval32 ic_ctime;          /*  32: last time inode changed */
    daddr32_t   ic_db[NDADDR];          /*  40: disk block addresses */
    daddr32_t   ic_ib[NIADDR];          /*  88: indirect blocks */
    int32_t     ic_flags;               /* 100: cflags */
    int32_t     ic_blocks;              /* 104: 512 byte blocks actually held */
    int32_t     ic_gen;                 /* 108: generation number */
    int32_t     ic_shadow;              /* 112: shadow inode */
    uint32_t    ic_uid;                 /* 116: long EFT version of uid */
    uint32_t    ic_gid;                 /* 120: long EFT version of gid */
    uint32_t    ic_oeftflag;            /* 124: extended attr directory ino, 0 = none */
};

struct direct {
    uint32_t    d_ino;                  /* inode number of entry */
    uint16_t    d_reclen;               /* length of this record */
    uint16_t    d_namlen;               /* length of string in d_name */
    char        d_name[0];              /* name with length <= MAXNAMLEN */
};
"""

c_ufs = cstruct().load(ufs_def)
c_ufs_endian = {"<": c_ufs, ">": cstruct(endian=">").load(ufs_def)}
