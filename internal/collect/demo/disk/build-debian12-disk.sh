#!/bin/sh
# Regenerates debian12-disk.img.gz: an 8 MiB disk with an MBR partition table and
# one ext4 filesystem made by the real mke2fs, holding a Debian 12 dpkg status
# database. Needs e2fsprogs, util-linux (sfdisk) and gzip; run it from this
# directory, for example inside a golang:trixie container after
# `apt-get install -y e2fsprogs fdisk`.
set -eu

root=$(mktemp -d)
trap 'rm -rf "$root" disk.img' EXIT

mkdir -p "$root/etc" "$root/usr/lib" "$root/var/lib/dpkg" "$root/lost+found"
cat > "$root/usr/lib/os-release" <<'OSREL'
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
ID=debian
VERSION_ID="12"
OSREL
ln -s ../usr/lib/os-release "$root/etc/os-release"

cat > "$root/var/lib/dpkg/status" <<'STATUS'
Package: base-files
Status: install ok installed
Architecture: amd64
Version: 12.4+deb12u5
Description: Debian base system miscellaneous files

Package: bash
Status: install ok installed
Architecture: amd64
Source: bash (5.2.15-2)
Version: 5.2.15-2+b2
Description: GNU Bourne Again SHell

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.11-1~deb12u2
Description: Secure Sockets Layer toolkit - shared libraries

Package: zlib1g
Status: install ok installed
Architecture: amd64
Source: zlib
Version: 1:1.2.13.dfsg-1
Description: compression library - runtime
STATUS

# Pin every file time so the image does not depend on when it is built.
epoch=1700000000
find "$root" -exec touch -h -d "@$epoch" {} +

# Partition 1 starts at sector 2048 (1 MiB) and runs to the end of the disk.
truncate -s 8M disk.img
echo 'label: dos
label-id: 0x5ca1ab1e
start=2048, type=83' | sfdisk --quiet disk.img

# Fixed UUID, hash seed and clock so the output is reproducible.
SOURCE_DATE_EPOCH=$epoch E2FSPROGS_FAKE_TIME=$epoch mke2fs -q -t ext4 -b 1024 -L root \
  -U 11111111-2222-3333-4444-555555555555 \
  -E offset=1048576,hash_seed=66666666-7777-8888-9999-000000000000 \
  -d "$root" disk.img 7168k

gzip -9 -n -c disk.img > debian12-disk.img.gz
