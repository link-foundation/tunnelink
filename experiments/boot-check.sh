#!/usr/bin/env bash
# Run as an unprivileged user on Ubuntu arm64. No host mounts or network backend.
set -euo pipefail
if [[ $(id -u) == 0 || $(uname -m) != aarch64 || $# != 2 ]]; then
  echo "Usage as a regular user on Ubuntu arm64: $0 /path/to/vmlinuz /lib/modules/VERSION/kernel" >&2
  exit 1
fi
kernel=$(realpath -e "$1")
modules=$(realpath -e "$2")
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
units=$root/etc/systemd/system
mkdir -p "$root"/{usr/{bin,sbin,lib/systemd,local/bin},opt/app/node_modules,dev,proc,sys,tmp,home,run,root,var/tmp} "$units"/multi-user.target.wants
for dir in bin sbin lib; do ln -s usr/$dir "$root/$dir"; done
ln -s ../run "$root/var/run"
# Ubuntu ships the systemd automounter prerequisite as a separate module.
zstd -dc "$modules/fs/autofs/autofs4.ko.zst" >"$root/autofs4.ko"
zstd -dc "$modules/drivers/net/dummy.ko.zst" >"$root/dummy.ko"
cat >"$root/init" <<'INIT'
#!/bin/sh
set -e
busybox insmod /autofs4.ko
busybox insmod /dummy.ko numdummies=1
exec /usr/lib/systemd/systemd
INIT
chmod +x "$root/init"
# Copy only executables, shared libraries and the package with its runtime dependencies.
install -m755 /usr/lib/systemd/{systemd,systemd-executor} "$root/usr/lib/systemd/"
for command in busybox systemctl node sing-box ip; do
  install -m755 "$(command -v "$command")" "$root/usr/bin/$command"
done
for command in sh env sleep cat grep sync; do ln -s busybox "$root/usr/bin/$command"; done
ldd "$root"/usr/bin/{systemctl,node,sing-box,ip} /usr/lib/systemd/{systemd,systemd-executor} |
  awk '/=> \//{print $3} $1 ~ /^\// && NF == 2 {print $1}' | sort -u |
  while read -r lib; do
    case "$lib" in
      /lib/*|/usr/lib/*) path=$lib ;;
      *) path=/usr/lib/aarch64-linux-gnu/$(basename "$lib") ;;
    esac
    install -D -m755 "$lib" "$root$path"
  done
cp -r bin src package.json "$root/opt/app/"
npm ls --omit=dev --parseable --all | tail -n+2 | while read -r dep; do
  [[ "$dep" == "$PWD"/node_modules/* ]] || exit 1
  cp -r --parents "${dep#"$PWD"/}" "$root/opt/app/"
done
ln -s /opt/app/bin/tunnelink.js "$root/usr/local/bin/tunnelink"
chmod +x "$root/opt/app/bin/tunnelink.js"
echo 'root:x:0:0:root:/root:/bin/sh' >"$root/etc/passwd"
echo 'root:x:0:' >"$root/etc/group"
echo 'ID=ubuntu' >"$root/etc/os-release"
echo 'fixture' >"$root/etc/hostname"
touch "$root/etc/machine-id"
for target in sysinit basic local-fs sockets paths timers slices network-online multi-user; do
  cp "/usr/lib/systemd/system/$target.target" "$units/"
done
ln -s multi-user.target "$units/default.target"
cat >"$units/probe.service" <<'UNIT'
[Unit]
Description=Guest-only service persistence test
[Service]
ExecStart=/bin/sh /probe
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
UNIT
ln -s ../probe.service "$units/multi-user.target.wants/"
mkdir "$root/www"
echo ok >"$root/www/index.html"
cat >"$root/loopback.json" <<'JSON'
{
  "log": {"level":"warn"},
  "inbounds": [{"type":"socks","listen":"127.0.0.1","listen_port":1080}],
  "route": {"rules":[{"ip_cidr":["192.0.2.1/32"],"action":"route-options","override_address":"127.0.0.1"}]},
  "outbounds": [{"type":"direct"}]
}
JSON
cat >"$root/test.lenv" <<'LENV'
via: 'socks5://127.0.0.1:1080'
probe: 'http://127.0.0.1:8080/'
routeCheck: tunnelink 192.0.2.1
timeout: 8000
LENV
cat >"$root/probe" <<'GUEST'
set -e
grep -q tunnelink.guest=1 /proc/cmdline
trap 'echo GUEST_FAILED; sync; busybox poweroff -f' EXIT
export SYSTEMD_PAGER=cat
ip link set lo up
ip link set dummy0 up
ip addr add 198.51.100.1/24 dev dummy0
ip route add default dev dummy0
busybox httpd -p 127.0.0.1:8080 -h /www
sing-box run -c /loopback.json &
wait_tun() {
  for i in $(busybox seq 1 40); do
    if test -d /sys/class/net/tunnelink && systemctl is-active --quiet tunnelink; then
      pid=$(systemctl show -p MainPID --value tunnelink)
      if test "$pid" -gt 0 && test "$pid" != "${1:-}" && ip route get 192.0.2.1 | grep 'dev tunnelink '; then
        # Only the SOCKS peer knows how to reach this address.
        test "$(busybox wget -q -T 5 -O - http://192.0.2.1:8080/)" = ok
        echo "Tunnelink active with PID $pid, HTTP through TUN passed"
        return
      fi
    fi
    sleep 1
  done
  systemctl status tunnelink || :
  exit 1
}
if ! test -e /installed; then
  tunnelink install --apply --config /test.lenv
fi
test "$(busybox stat -c %a /etc/tunnelink/service.lenv)" = 600
systemctl is-enabled tunnelink
wait_tun
if test -e /installed; then
  old=$(systemctl show -p MainPID --value tunnelink)
  systemctl kill --signal=TERM --kill-whom=main tunnelink
  wait_tun "$old"
  echo GUEST_RESTARTED
else
  echo yes >/installed
  echo GUEST_INSTALLED
fi
trap - EXIT
sync
busybox poweroff -f
GUEST
mke2fs -q -t ext4 -d "$root" -F "$work/disk.img" 320M
for marker in INSTALLED RESTARTED; do
  qemu-system-aarch64 -nodefaults -no-reboot -display none -serial stdio -monitor none \
    -machine virt -cpu max -accel tcg,tb-size=32 -smp 1 -m 512 \
    -nic none \
    -drive "file=$work/disk.img,format=raw,if=virtio" -kernel "$kernel" \
    -append 'root=/dev/vda rw console=ttyAMA0 init=/init loglevel=3 systemd.log_target=console systemd.default_standard_error=tty tunnelink.guest=1 panic=1' |
    tee "$work/serial.log"
  grep -q "^GUEST_$marker" "$work/serial.log"
  if grep -q '^GUEST_FAILED' "$work/serial.log"; then exit 1; fi
done
