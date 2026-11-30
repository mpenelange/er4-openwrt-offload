# er4-openwrt-offload

Hardware flow offload for stock OpenWrt on the Ubiquiti EdgeRouter 4.

A small patch to the Octeon ethernet driver plus a kmod that forwards flows handed to it by
nf_flowtable (fw4 `flow_offloading_hw`). The kernel's vermagic stays the same as the official
release, so official packages and kmods still install.

Offloads IPv4/IPv6 TCP and UDP between the ethernet ports, IPv4 NAT, single 802.1Q tags, and
PPPoE (IPv4 and IPv6, untagged or in one tag) on either side, and GRE passing through (version 0,
without NAT: what nf_flowtable offers), also in and out of bonds of the ethernet ports. IPv6 NAT,
PPTP, tunnels ending on the router and so on stay in the software path.

## Install

Flash the sysupgrade image from the `openwrt-<version>` release (`sysupgrade -v <file>`). It is
the official OpenWrt build plus patch 703 (the driver hooks), with the same kernel, so official
packages and kmods install as usual, and with the offload already in it:
`kmod-octeon-offload` (flow offload turned on in fw4, packet steering on all cores) and
`kmod-octeon-crypto-aes`. Counters are in `/proc/octeon_offload`. The image's name says which
kmod release it carries (`offload-r<N>`). The release also has the initramfs image (first
installs, recovery: it has the kernel but not the kmods) and the ImageBuilder the images are made
with.

The images leave out OpenWrt's attended sysupgrade (owut and its LuCI app): it would flash an
official image, which lacks patch 703. To upgrade, flash a newer image from here.

Newer kmods come from the feed the image carries, without flashing: `apk update && apk upgrade
kmod-octeon-offload`. Every kmod release stays available as `octeon-offload-r<N>`, with its apks
and the images built with it, and the feed lists every version: going back is
`apk add kmod-octeon-offload=<kernel>-r<N>` (e.g. `=6.12.112-r7`), or flashing that release's
image.

### Packages you add

A sysupgrade keeps your settings, not the packages you added with apk: the new image replaces
the whole root file system. The images carry `apk-restore` for that. With `sysupgrade -k` (in
LuCI: "Include in backup a list of current installed packages") it
saves, with the settings, the names of the packages you asked for (`/etc/apk/world` beyond the
image's own), and on the new image's first boot it installs them again from the feeds, once
they can be reached, as built for the new release. Progress is in `logread -e apk-restore`;
anything that couldn't be installed (dropped or renamed in the new release) is listed in
`/etc/apk-restore.failed`. Packages you removed from the image come back, and versions you
pinned (`apk add foo=1.2`) become the newest again. Without `-k`, or with `-n` (settings not
kept), the new image starts with only its own packages.

The feed is at `https://mpenelange.github.io/er4-openwrt-offload/<openwrt version>/packages.adb`,
signed with [keys/er4-offload.pem](keys/er4-offload.pem). On an image without it:

```sh
wget -O /etc/apk/keys/er4-offload.pem https://mpenelange.github.io/er4-openwrt-offload/er4-offload.pem
echo https://mpenelange.github.io/er4-openwrt-offload/25.12.6/packages.adb > /etc/apk/repositories.d/er4-offload.list
```

## Build

CI (`.github/workflows/`) splits the slow part from the fast one:

- `image.yml` builds the base: OpenWrt from source with patch 703 (hours), and its ImageBuilder.
  It only runs for a new OpenWrt release or a change to the patch. A tag `openwrt-<version>`
  publishes that release's ImageBuilder, base manifest and initramfs; a push to main is a test
  build.
- `kmod.yml` builds the kmods with the official SDK and assembles the images from the
  ImageBuilder (minutes): the base's package set, without attended sysupgrade, plus the kmods and
  the feed. Every run replaces the images in `openwrt-<version>`; a kmod whose `PKG_RELEASE`
  isn't released yet is published as `octeon-offload-r<N>`, with its images, and added to the
  feed. It runs on a push to main that touches the packages, and after every base build.

Development happens on main. The base, by hand:

```sh
git clone --branch v25.12.6 https://github.com/openwrt/openwrt.git
cd openwrt
cp ../er4-openwrt-offload/patches/octeon-6.12/*.patch target/linux/octeon/patches-6.12/
./scripts/feeds update -a && ./scripts/feeds install -a
curl -fLo .config https://downloads.openwrt.org/releases/25.12.6/targets/octeon/generic/config.buildinfo
make defconfig && make -j$(nproc) IGNORE_ERRORS=m
```

An image from its ImageBuilder (`bin/targets/octeon/generic/openwrt-imagebuilder-*.tar.zst`, or
the one in the release), with the kmods' apks in its `packages/`:

```sh
make image PROFILE=ubnt_edgerouter-4 PACKAGES="kmod-octeon-offload kmod-octeon-crypto-aes -owut -luci-app-attendedsysupgrade"
```

The kernel's vermagic must match the official one, or official kmods (and ours) won't install:
`cat build_dir/target-*/linux-octeon_generic/linux-*/.vermagic` must print the hash after the
`~` in the `kernel` entry of the release's `targets/octeon/generic/packages/index.json`.

The kmods, with the official SDK (`openwrt-sdk-25.12.6-octeon-generic_*.tar.zst`): the SDK's
kernel only lacks patch 703's header, which is all the kmod needs (it reaches the driver through
`symbol_get()`):

```sh
cd build_dir/target-*/linux-*/linux-*
git apply --include='arch/mips/include/asm/octeon/octeon-ethernet-offload.h' \
	.../er4-openwrt-offload/patches/octeon-6.12/*.patch
cd -
cp -r .../er4-openwrt-offload/package/kernel/octeon-offload .../er4-openwrt-offload/package/kernel/octeon-crypto-aes package/
./scripts/feeds update base && ./scripts/feeds install -p base -a
echo CONFIG_PACKAGE_kmod-octeon-offload=m >> .config
make defconfig && make package/octeon-offload/compile
```

## PPPoE

nf_flowtable hands PPPoE flows over with the port under ppp0 as the way in and out, the PPPoE
server's MAC as the destination, and a PPPoE push for the session. The rule has no PPPoE match,
so the module reads the session from nf_flowtable's flow tuple (the rule's cookie). Received
PPPoE packets are checked in software (PIP doesn't parse IP inside PPPoE): the header, lengths
and the IPv4 header checksum. A NAT'd L4 checksum is updated in place rather than recomputed by
PKO, so a corrupt packet stays corrupt. Packets bigger than ppp0's MTU (1492) go to the stack.
When a PPP device goes down or changes MTU, all PPPoE flows are dropped from the offload and come
back through the software path. `pppoe_flows` in `/proc/octeon_offload` counts the ones received
over PPPoE, and `to_stack_malformed` counts PPPoE packets whose headers didn't check out.

## GRE

fw4 only hands TCP and UDP flows to the flowtable (`meta l4proto { tcp, udp } flow add @ft`), so
GRE passing through is never offered to any offload on a stock firewall. To offload it, add the
rule yourself, e.g. in an fw4 include for the forward chain:

```
meta l4proto gre flow add @ft
```

Only GRE version 0 without NAT is offloaded (nf_flowtable's limit), between two hosts that both
have public, un-NAT'd addresses or across a routed (not masqueraded) LAN.

## Bonding

Bonding (kmod-bonding, unpatched) has no `ndo_fill_forward_path` in 6.12, so nf_flowtable hands
over flows with the bond as the way in or out. The module binds to the bond's flowtable (fw4 puts
the bond itself there), matches packets from its slaves as received on the bond, and sends each
flow out of the slave the bond would pick. It copies the bond's layer2, layer2+3 or layer3+4 hash
and picks from the bond's current slave list, so failover moves flows with it. That works for
balance-xor and 802.3ad bonds whose slaves are all Octeon ports. Other modes and policies are
refused (`refused_bond`). Flows through a bond are dropped from the offload when a slave joins or
leaves, on 802.3ad state changes and failover, and when a bond option changes.

## Using the other cores

Offloaded flows don't need them: the offload forwards a gigabit at about a fifth of one core. What
isn't offloaded (new connections, VPNs, traffic to the router) goes through the kernel, and RPS
spreads that over the cores. OpenWrt's packet steering sets RPS, but its default (`1`, one CPU per
device) puts all four ports on CPU0, as they share one platform device; the kmod's first-boot
defaults set `network.globals.packet_steering=2` (every CPU) unless it's off (`0`).

### Multi-core receive (experimental)

octeon-ethernet can also receive on several POW groups, one IRQ and NAPI each:
`octeon_ethernet.receive_group_order=2` on the kernel command line gives 4 (it is built in, so the
parameter can't be set at runtime; add it to U-Boot's `bootcmd`). `/etc/init.d/octeon-offload`
then pins each group's IRQ to its own core. The images here don't set it. On the router, with two
of its ports cabled together and both ends of the traffic on the router itself, a port's PKO queue
stopped sending under heavy forwarding (only a reboot recovered it): with 4 groups even without the
kmod, and once with one group and the kmod, but never with the official kernel. It is not
understood yet.

PIP doesn't look inside PPPoE, so with several groups all of one session's packets land on one
core. `options octeon-offload pppoe_rx_spread=1` (in `/etc/modules.d/`; it only takes effect when
the module loads) makes each port that forwards PPPoE tag non-IP packets by the session ID and the
inner IPv4 addresses and ports (or 12 bytes of the IPv6 source address). It is off by default; the
module puts the PIP settings back when it unloads.

## IPsec crypto

`kmod-octeon-crypto-aes` (in the images, and in the feed) registers `aes`, `cbc(aes)`, `ctr(aes)`
and `gcm(aes)` on the cores' COP2 AES and GF(2^128) units, at a priority above the generic code.
xfrm and strongSwan pick them up without any configuration: `rfc4106(gcm(aes))` comes from the
kernel's template, and AES-CBC with HMAC from `authenc` over it and octeon-sha1/sha256.
WireGuard gains nothing, since there is no ChaCha20/Poly1305 hardware. ESP device offload
(`CONFIG_XFRM_OFFLOAD`) is left out on purpose: it would change the vermagic. The official kernel
skips the crypto self-tests (`CRYPTO_MANAGER_DISABLE_TESTS=y`), so
`kmod-octeon-crypto-aes-test` provides `octeon-crypto-aes-test`, which runs known-answer vectors
and comparisons with the generic drivers, plus an ESP loopback. Details are in
`package/kernel/octeon-crypto-aes/files/README`.

GPL-2.0.
