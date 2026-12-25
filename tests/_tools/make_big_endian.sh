#!/bin/sh
# Create a small UFS1 filesystem with the byte order of SPARC systems, which needs makefs.
#
# Usage: make_big_endian.sh OUTPUT_FILE
set -eu

out=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/root/dir"
echo "small file" > "$work/root/file"
# This file has indirect blocks
python3 -c "import sys; sys.stdout.buffer.write(b''.join(i.to_bytes(4, 'big') * 256 for i in range(120)))" > "$work/root/dir/large"
# The target of a short symbolic link is in the inode, and a longer one is in a block
ln -s dir/large "$work/root/short"
ln -s "dir/$(printf './%.0s' $(seq 60))large" "$work/root/long"

makefs -t ffs -B be -o version=1,bsize=8192,fsize=1024 -s 1m -T 1798197241 "$work/image" "$work/root"
gzip -9nc "$work/image" > "$out"
