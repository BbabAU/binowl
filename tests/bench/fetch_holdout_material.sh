#!/bin/bash
# 留出评测集采集：Windows wheel（真实 PE）+ Debian i386/armhf 包（真实 ELF32）
cd /tmp/ho || exit 1
for p in pywin32 lxml Pillow numpy; do
  python3 -m pip download --no-deps --only-binary=:all: --platform win_amd64 --python-version 3.12 -d wheels -q "$p"
  python3 -m pip download --no-deps --only-binary=:all: --platform win32 --python-version 3.12 -d wheels -q "$p"
done
for d in i386 armhf; do
  curl -s "https://deb.debian.org/debian/dists/trixie/main/binary-$d/Packages.xz" | xz -dc > "deb/P_$d"
  for pkg in busybox dash; do
    f=$(awk -v p="$pkg" '$1=="Package:"&&$2==p{f=1} f&&$1=="Filename:"{print $2; f=0}' "deb/P_$d" | head -1)
    [ -n "$f" ] && curl -s -o "deb/${d}_$(basename "$f")" "https://deb.debian.org/debian/$f"
  done
done
echo FETCH_DONE
