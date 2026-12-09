#!/bin/bash
set -Eeuo pipefail

if [[ ${1:-} == "--reconfigure" ]]; then
  umask 077
  install -d -m 700 /var/lib/rustfs-spot
  install -m 600 /home/spotrun/service.env /var/lib/rustfs-spot/env
  rm -f /home/spotrun/service.env
  binary=/opt/rustfs-spot/package/usr/bin/rustfs
  [[ -x $binary ]]
  systemctl stop rustfs-spot-test 2>/dev/null || true
  systemctl reset-failed rustfs-spot-test 2>/dev/null || true
  systemd-run --quiet --unit rustfs-spot-test --property User=spotrun --property EnvironmentFile=/var/lib/rustfs-spot/env "$binary"
  exit 0
fi

package_hash=$1
candidate_hash=$2
disk_bytes=$3
shift 3
[[ $# -ge 1 && $# -le 16 ]]
umask 077
install -d -m 700 /var/lib/rustfs-spot
install -d -m 755 /opt/rustfs-spot
install -m 600 /home/spotrun/service.env /var/lib/rustfs-spot/env
rm /home/spotrun/service.env
install -d /opt/rustfs-spot/package
echo "$package_hash  /home/spotrun/rustfs.deb" | sha256sum -c -
/usr/bin/dpkg-deb --extract /home/spotrun/rustfs.deb /opt/rustfs-spot/package
binary=/opt/rustfs-spot/package/usr/bin/rustfs
echo "$candidate_hash  $binary" | sha256sum -c -
root_dev=$(findmnt -n -o SOURCE /)
root_block=$(lsblk -n -o PKNAME "$root_dev" | head -1)
root_block=${root_block:-${root_dev#/dev/}}
mounts=()
declare -A used
index=0
for arg in "$@"; do
  disk_id=${arg%%:*}
  cloud_device=${arg#*:}
  device=$(lsblk -dn -o PATH,SERIAL | awk -v id="$disk_id" '$2==id {print $1; exit}')
  if [[ -z $device ]]; then
    device=$cloud_device
    if [[ ! -b $device && $device == /dev/xvd? ]]; then device=/dev/vd${device#/dev/xvd}; fi
  fi
  [[ $disk_id == d-* && -b $device && $device != /dev/"$root_block" && $device != "$root_dev" ]]
  [[ ! ${used[$device]+seen} ]]
  used[$device]=1
  [[ $(lsblk -dn -o TYPE "$device") == disk ]]
  [[ $(blockdev --getsize64 "$device") == "$disk_bytes" ]]
  [[ $(lsblk -nr -o TYPE "$device" | wc -l) == 1 ]]
  [[ -z $(lsblk -nr -o MOUNTPOINT "$device") && -z $(wipefs -n "$device") ]]
  mounts+=("$device")
done
for device in "${mounts[@]}"; do
  ((index+=1))
  target=/mnt/rustfs-spot/disk$index
  install -d "$target"
  mkfs.ext4 -q -m 0 "$device"
  mount "$device" "$target"
  chown spotrun:spotrun "$target"
  printf '%s %s\n' "$device" "$target"
done
systemd-run --quiet --unit rustfs-spot-test --property User=spotrun --property EnvironmentFile=/var/lib/rustfs-spot/env "$binary"
lsblk -o NAME,TYPE,SIZE,MOUNTPOINT
