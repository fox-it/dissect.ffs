#!/bin/sh
# Create a small filesystem on Solaris 10, as root.
#
# Usage: make_solaris.sh OUTPUT_FILE
#
# The checksums that this prints are in test_ffs_solaris. Compress the file with ``gzip -9n`` afterwards.
set -e

TZ=UTC
export TZ

mkfile 2m "$1"
device=$(lofiadm -a "$1")
echo y | mkfs -F ufs -o nsect=32,ntrack=4,bsize=8192,fragsize=1024 "$(echo "$device" | sed s/lofi/rlofi/)" 4096
mount -F ufs "$device" /mnt
cd /mnt

echo "small file" > file
touch -t 202601020304.05 file
ln file hard
mkfifo fifo
mknod dev b 32 5
mkdir dir many
# This file has indirect blocks
perl -e 'for (0..119) { print pack("N", $_) x 256 }' > dir/large
# This one has blocks with two levels of indirect blocks, and almost none of its blocks exist
echo end | dd of=sparse bs=1024 seek=17000
# The target of a short symbolic link is in the inode, and a longer one is in a block
ln -s dir/large short
perl -e 'symlink("dir/" . "./" x 60 . "large", "long")'
# These do not fit in the 16-bit fields for the user and group
echo owner > owner
chown 70000:80000 owner
chmod 4711 owner
# Entries that were removed stay in the directory
perl -e 'for (0..99) { open(F, sprintf(">many/file%02d", $_)); printf F "%02d\n", $_ }'
rm many/file5?

digest -v -a sha1 file dir/large sparse many/file99
cd /
umount /mnt
lofiadm -d "$device"
