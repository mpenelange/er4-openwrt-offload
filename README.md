# er4-openwrt-offload

Hardware flow offload for stock OpenWrt on the Ubiquiti EdgeRouter 4.

A small patch to the Octeon ethernet driver plus a kmod that forwards flows handed to it by
nf_flowtable (fw4 `flow_offloading_hw`). The kernel's vermagic stays the same as the official
release, so official packages and kmods still install.

Offloads IPv4/IPv6 TCP and UDP between the ethernet ports, IPv4 NAT, single 802.1Q tags, and
PPPoE (IPv4 and IPv6, untagged or in one tag) on either side, and GRE passing through (version 0,
without NAT: what nf_flowtable offers), also in and out of bonds of the ethernet ports. IPv6 NAT,
PPTP, tunnels ending on the router and so on stay in the software path.

## Build

```sh
git clone --branch v25.12.6 https://github.com/openwrt/openwrt.git
cd openwrt
cp ../er4-openwrt-offload/patches/octeon-6.12/*.patch target/linux/octeon/patches-6.12/
cp -r ../er4-openwrt-offload/package/kernel/octeon-offload ../er4-openwrt-offload/package/kernel/octeon-crypto-aes package/kernel/
sed -i '/^  DEVICE_DTS := cn7130_ubnt_edgerouter-4$/a\  CMDLINE += octeon_ethernet.receive_group_order=2' target/linux/octeon/image/Makefile
./scripts/feeds update -a && ./scripts/feeds install -a
curl -fLo .config https://downloads.openwrt.org/releases/25.12.6/targets/octeon/generic/config.buildinfo
echo CONFIG_PACKAGE_kmod-octeon-offload=y >> .config
echo CONFIG_PACKAGE_kmod-octeon-crypto-aes=m >> .config
make defconfig && make -j$(nproc) IGNORE_ERRORS=m
```

The kernel's vermagic must match the official one, or official kmods won't install:
`cat build_dir/target-*/linux-octeon_generic/linux-*/.vermagic` must print the hash after the
`~` in the `kernel` entry of the release's `targets/octeon/generic/packages/index.json`.

Install the sysupgrade image as usual. Counters are in `/proc/octeon_offload`.

Ready-built images and the kmod for each 25.12 release are on the
[releases page](https://github.com/mpenelange/er4-openwrt-offload/releases), built by
`.github/workflows/build.yml`. Development happens on main, whose builds are kept with the CI
run for testing; a tag `openwrt-<version>` marks the code released for that OpenWrt version.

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

## Bonding

Bonding (kmod-bonding, unpatched) has no `ndo_fill_forward_path` in 6.12, so nf_flowtable hands
over flows with the bond as the way in or out. The module binds to the bond's flowtable (fw4 puts
the bond itself there), matches packets from its slaves as received on the bond, and sends each
flow out of the slave the bond would pick. It copies the bond's layer2, layer2+3 or layer3+4 hash
and picks from the bond's current slave list, so failover moves flows with it. That works for
balance-xor and 802.3ad bonds whose slaves are all Octeon ports. Other modes and policies are
refused (`refused_bond`). Flows through a bond are dropped from the offload when a slave joins or
leaves, on 802.3ad state changes and failover, and when a bond option changes.

## Multi-core receive

Stock octeon-ethernet receives on one POW group, so one core handles every packet. These images
add `octeon_ethernet.receive_group_order=2` to the kernel command line, which gives 4 groups, each
with its own IRQ and NAPI. PIP puts each packet in a group by its 5-tuple tag, so a flow always
stays on one core and in order. `/etc/init.d/octeon-offload` (from the kmod) pins each group's IRQ
to its own core. `grep Ethernet /proc/interrupts` shows four lines, each counting on its own CPU.

The driver is built in, so the parameter can only go on the command line (it is read-only at
runtime). It goes in the image's command line (`CMDLINE` in target/linux/octeon/image/Makefile,
appended to the one U-Boot passes), not in `CONFIG_CMDLINE`, so the kernel config and the vermagic
stay the same. On a stock image you can add it to U-Boot's `bootcmd` instead.

PIP doesn't look inside PPPoE, so with one PPPoE session all its packets get the same tag and
land on one core. `options octeon-offload pppoe_rx_spread=1` (in `/etc/modules.d/`; it only takes
effect when the module loads) makes each port that forwards PPPoE tag non-IP packets by the
session ID and the inner IPv4 addresses and ports (or 12 bytes of the IPv6 source address), so
PPPoE flows spread over the cores too. It is off by default until it has been measured on
hardware; the module puts the PIP settings back when it unloads.

The offload is safe on several cores at once: the counters are per CPU, and
`cvm_oct_offload_xmit()` sends under the same per-queue lock as `cvm_oct_xmit()`.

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
