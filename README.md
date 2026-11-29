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

1. Flash the image from the `openwrt-<version>` release (sysupgrade as usual). It is the official
   OpenWrt build plus patch 703 (the driver hooks), with the same kernel, so official packages and
   kmods install as usual. It carries this project's kmod feed and its signing key.
2. Install the offload: `apk update && apk add kmod-octeon-offload`. Counters are in
   `/proc/octeon_offload`. For IPsec, also `apk add kmod-octeon-crypto-aes`.

Every kmod version stays available: each is its own release (`octeon-offload-r<N>`), and the feed
lists them all, so going back is `apk add kmod-octeon-offload=<kernel>-r<N>` (e.g.
`=6.12.112-r7`). A sysupgrade drops apk-installed packages: install the kmod again afterwards.

The feed is at `https://mpenelange.github.io/er4-openwrt-offload/<openwrt version>/packages.adb`,
signed with [keys/er4-offload.pem](keys/er4-offload.pem). On an image without it:

```sh
wget -O /etc/apk/keys/er4-offload.pem https://mpenelange.github.io/er4-openwrt-offload/er4-offload.pem
echo https://mpenelange.github.io/er4-openwrt-offload/25.12.6/packages.adb > /etc/apk/repositories.d/er4-offload.list
```

## Build

CI does both (`.github/workflows/`): `image.yml` builds the image, `kmod.yml` the kmods. Development
happens on main. A push there builds a test image (kept with the run) and the kmods; a kmod whose
`PKG_RELEASE` isn't released yet is published as `octeon-offload-r<N>` and added to the feed. A
tag `openwrt-<version>` publishes the image for that OpenWrt release.

The image, by hand:

```sh
git clone --branch v25.12.6 https://github.com/openwrt/openwrt.git
cd openwrt
cp ../er4-openwrt-offload/patches/octeon-6.12/*.patch target/linux/octeon/patches-6.12/
./scripts/feeds update -a && ./scripts/feeds install -a
curl -fLo .config https://downloads.openwrt.org/releases/25.12.6/targets/octeon/generic/config.buildinfo
make defconfig && make -j$(nproc) IGNORE_ERRORS=m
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

`kmod-octeon-crypto-aes` (a separate apk, not in the image) registers `aes`, `cbc(aes)`, `ctr(aes)`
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
