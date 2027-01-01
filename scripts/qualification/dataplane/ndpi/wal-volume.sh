#!/bin/bash
# Optional fixed-size ext4 WAL on a one-disk test VM. Caller owns the EXIT trap.
# Only "prepare" may create a file. An existing image is never reformatted.
wal_store=/var/lib/gfw-lab
wal_image=$wal_store/wal.ext4
wal_bytes=8589934592
wal_loop=
wal_mount=

wal_volume_lock() {
 [[ $EUID == 0 && ! -L $wal_store && -d $wal_store ]]
 [[ $(stat -c '%u:%a' "$wal_store") == 0:700 ]]
 exec {wal_lock_fd}<"$wal_store"
 flock -n "$wal_lock_fd"
}

wal_volume_check() {
 [[ -f $wal_image && ! -L $wal_image && $(stat -c '%u:%a:%h:%s' "$wal_image") == "0:600:1:$wal_bytes" ]]
 local allocated
 allocated=$(stat -c %b "$wal_image")
 (( allocated*512 >= wal_bytes ))
 [[ $(blkid -p -s TYPE -o value "$wal_image") == ext4 ]]
 [[ $(blkid -p -s LABEL -o value "$wal_image") == GFW-LAB-WAL ]]
 local existing
 existing=$(losetup -j "$wal_image")
 [[ -z $existing ]]
 echo "GFW WAL reserve bytes=$wal_bytes allocated=$((allocated*512))"
}

wal_volume_open() {
 wal_volume_lock
 wal_volume_check
 local dev
 dev=$(findmnt -rno MAJ:MIN -T "$wal_image")
 [[ $dev =~ ^[0-9]+:[0-9]+$ && -r /sys/dev/block/$dev/stat ]]
 wal_mount=$(mktemp -d "$wal_store/mount.XXXXXXXX")
 wal_loop=$(losetup --find --show --sector-size 4096 --direct-io=on "$wal_image")
 [[ $wal_loop =~ ^/dev/loop[0-9]+$ && $(cat "/sys/block/${wal_loop##*/}/loop/dio") == 1 ]]
 mount -t ext4 -o nodev,nosuid,noexec,noatime,nodiscard "$wal_loop" "$wal_mount"
 [[ $(findmnt -no SOURCE -M "$wal_mount") == "$wal_loop" ]]
 chmod 0700 "$wal_mount"
 # Refuse to start a new experiment with any unreconciled WAL.
 local entries
 entries=$(find "$wal_mount" -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit)
 if [[ -n $entries ]];then
   echo 'Retained lab WAL on volume. Inspect pending files before a new test.' >&2
   return 1
 fi
 echo "GFW WAL volume ext4 backing=$dev loop=$(findmnt -rno MAJ:MIN -M "$wal_mount") direct=1"
 wal_backing=$dev
}

wal_volume_close() {
 [[ -n $wal_mount || -n $wal_loop ]] || return 0
 if [[ -n $wal_mount ]] && mountpoint -q "$wal_mount";then
   [[ -n $wal_loop && $(findmnt -no SOURCE -M "$wal_mount") == "$wal_loop" ]] || return 1
   umount "$wal_mount" || return 1
 fi
 if [[ -n $wal_loop ]];then
   [[ $(losetup -nO BACK-FILE "$wal_loop") == "$wal_image" ]] || return 1
   losetup -d "$wal_loop" || return 1
   wal_loop=
 fi
 if [[ -n $wal_mount ]];then
   rmdir -- "$wal_mount" || return 1
   wal_mount=
 fi
 echo 'GFW WAL volume detached'
}

if [[ ${BASH_SOURCE[0]} == "$0" ]];then
 set -euo pipefail
 umask 077
 case ${1:-} in
   prepare)
     if [[ ! -e $wal_store ]];then mkdir -m700 "$wal_store";fi
     wal_volume_lock
     if [[ -e $wal_image || -L $wal_image ]];then echo "WAL image already exists" >&2; exit 1;fi
     [[ $(findmnt -no FSTYPE -T "$wal_store") == ext4 ]]
     (( $(df -B1 --output=avail "$wal_store" | tail -1) > wal_bytes + 32*1024*1024*1024 ))
     tmp=$(mktemp "$wal_store/wal.new.XXXXXXXX")
     trap 'if [[ -f $tmp ]];then unlink "$tmp";fi' EXIT
     fallocate -l "$wal_bytes" "$tmp"
     mkfs.ext4 -q -L GFW-LAB-WAL -m 0 -i 262144 -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 "$tmp"
     sync "$tmp"
     ln -T -- "$tmp" "$wal_image"
     unlink "$tmp"
     trap - EXIT
     sync "$wal_store"
     wal_volume_check
     ;;
   check)
     trap wal_volume_close EXIT
     wal_volume_open
     df -B1 "$wal_mount"
     ;;
   *) echo "usage: bash wal-volume.sh prepare|check" >&2; exit 2 ;;
 esac
fi
