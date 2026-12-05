# Install

Flash the sysupgrade image from the `openwrt-<version>` release (`sysupgrade -v <file>`). It is
the official OpenWrt build plus patch 703 (the driver hooks) and patch 704 (a fix for transmit
stalls and memory corruption under load on the CN70XX, see [pko-queue-mode.md](pko-queue-mode.md)), with the same kernel, so official
packages and kmods install as usual, and with the offload already in it:
`kmod-octeon-offload` (flow offload turned on in fw4, packet steering on all cores) and
`kmod-octeon-crypto-aes`. Counters are in `/proc/octeon_offload`. The image's name says which
kmod release it carries (`offload-r<N>`). The release also has the initramfs image (first
installs, recovery: it has the kernel but not the kmods) and the ImageBuilder the images are made
with.

The images leave out OpenWrt's attended sysupgrade (owut and its LuCI app): it would flash an
official image, which lacks patches 703 and 704. To upgrade, flash a newer image from here.

Newer kmods come from the feed the image carries, without flashing: `apk update && apk upgrade
kmod-octeon-offload`. Every kmod release stays available as `octeon-offload-r<N>`, with its apks
and the images built with it, and the feed lists every version: going back is
`apk add kmod-octeon-offload=<kernel>-r<N>` (e.g. `=6.12.112-r7`), or flashing that release's
image.

## Packages you add

A sysupgrade keeps your settings, not the packages you added with apk: the new image replaces
the whole root file system. The images carry `apk-restore` for that. With `sysupgrade -k` (in
LuCI: "Include in backup a list of current installed packages") it
saves, with the settings, the names of the packages you asked for (`/etc/apk/world` beyond the
image's own), and on the new image's first boot it installs them again from the feeds, once
they can be reached, as built for the new release. If one of them brought the protocol of an
interface in your settings (xfrm, WireGuard and the like), the network is restarted once so that
interface comes up. Progress is in `logread -e apk-restore`;
anything that couldn't be installed (dropped or renamed in the new release) is listed in
`/etc/apk-restore.failed`. Packages you removed from the image come back, and versions you
pinned (`apk add foo=1.2`) become the newest again. Without `-k`, or with `-n` (settings not
kept), the new image starts with only its own packages.

The feed is at `https://mpenelange.github.io/er4-openwrt-offload/<openwrt version>/packages.adb`,
signed with [keys/er4-offload.pem](../keys/er4-offload.pem). On an image without it:

```sh
wget -O /etc/apk/keys/er4-offload.pem https://mpenelange.github.io/er4-openwrt-offload/er4-offload.pem
echo https://mpenelange.github.io/er4-openwrt-offload/25.12.6/packages.adb > /etc/apk/repositories.d/er4-offload.list
```
