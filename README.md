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
the official OpenWrt build plus patch 703 (the driver hooks) and patch 704 (a fix for transmit
stalls and memory corruption under load on the CN70XX, see below), with the same kernel, so official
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

## Patch 704: the PKO queue mode

Not part of the offload, but every CN70XX board on the mainline driver needs it, with or without
the kmod. The kernel sizes the packet output unit's (PKO) internal queue memory for the queues in
use (`PKO_REG_QUEUE_MODE`) on older chips only; on the CN70XX the register stays at 0, where the
vendor's SDK sets it. Left at 0, an EdgeRouter 4 under sustained load in both directions loses its
place in a transmit queue every few minutes: PKO takes a command word for a buffer pointer and
frees it to the packet pool (a received packet is then written to memory that was never a packet
buffer), raises `PKO_REG_ERROR[CURRZERO]` and stops sending on that port until a reboot. The
official OpenWrt kernel does this too. With the patch the same load ran 55 minutes without a
stall; set back to 0 on the same boot it stalled within 6 minutes.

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
core. `options octeon-offload pppoe_rx_spread=1` (in `/etc/modules.conf`; it only takes effect when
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

### ESP receive fast path (experimental, off by default)

With `esp_fastpath=1`, `kmod-octeon-offload` decrypts received tunnel mode ESP itself, in the
driver's receive path, instead of sending it up the stack (outer `ip_rcv`, conntrack, the UDP
socket, `xfrm_input`, a gro_cell, then the inner packet's forwarding). The inner packet then takes
the forwarding offload as a packet received on the SA's xfrm interface: out through PKO if
nf_flowtable offloaded its flow, to the stack as a packet from that interface if not. Only the
receive side; sending is `esp_fastpath_out`, below.

```sh
echo 1 > /sys/module/octeon_offload/parameters/esp_fastpath   # 0 turns it off again
# or at load time: options octeon-offload esp_fastpath=1   (in /etc/modules.conf)
```

It can be switched at any time. The xfrm interface has to be one of the flowtable's devices (fw4
puts a zone's devices there), as for the software flowtable. While it is off, flows received on
an xfrm interface are refused (`refused_esp_off`) and nothing else changes.

What is handled: IPv4 ESP in UDP to port 4500 (NAT traversal) or plain ESP, to an address of the
router, in one buffer and unfragmented, for an SA that is valid, inbound, IPv4 tunnel mode,
`rfc4106(gcm(aes))` with a 16 byte ICV on a synchronous transform (the SA's own, so COP2 AES with
`kmod-octeon-crypto-aes`), without ESN and with a replay window of at most 32, and bound by its
`if_id` to an xfrm interface that is up, in the same network namespace and not in a VRF.
Everything else goes to the stack untouched, and every such decision is made before the packet is
decrypted (decryption is in place). One `esp_punt_*` counter each in `/proc/octeon_offload`:

| counter | left to the stack because |
| --- | --- |
| `not_esp` | IKE (four zero bytes), a NAT keepalive, or too short or inconsistent lengths |
| `not_local` | the destination isn't an address of this router |
| `no_state` | no SA with this SPI and destination |
| `state` | the SA isn't valid (larval, expired, deleted), or is an outbound one |
| `mode` | not IPv4 tunnel mode |
| `encap` | UDP encapsulation doesn't match the SA's, or the peer's address or port changed (the stack tells strongSwan) |
| `algo` | not AES-GCM with a 16 byte ICV |
| `async` | the SA's transform is asynchronous |
| `reqsize` | its request doesn't fit the per-CPU one (2048 bytes of context) |
| `replay_mode` | ESN, or a replay window over 32 packets |
| `flags` | the SA has a mark, an output mark, DSCP copying, device offload or a security context |
| `aevent` | something listens for xfrm replay events |
| `no_dev` | no usable xfrm interface for the SA's `if_id` |
| `nopolicy` | the xfrm interface has `disable_policy` set |
| `expired` | the SA's hard lifetime ran out with this packet |

The SA is looked up for every packet (`xfrm_state_lookup`), and the rest follows `xfrm_input()`
and `esp_input()` step by step on that state: replay check and lifetime under the state's lock,
decryption without it, then the replay check again, the window, and the byte, packet and
last-used counts. So `ip -s xfrm state`, lifetimes and rekeying work as before, and the stack
may handle other packets of the same SA at the same time. After decryption a packet is accepted
or dropped, never handed back encrypted: `esp_replay`, `esp_auth_fail` (ICV), `esp_crypto_err`,
`esp_bad_trailer` (padding longer than the payload, or a next header that is neither IPv4 nor
IPv6), `esp_dummy` (next header 59), `esp_nomem`. Drops count as `rx_errors` on the xfrm
interface, as with the stack.

Policy: a decrypted packet that goes to the stack (`esp_to_stack`: no offloaded flow, TCP
SYN/FIN/RST, IP options, fragments, too big for the way out, IPv6 inside, or an inner header that
doesn't check out, `esp_inner_bad`) carries its SA in a secpath as from `xfrm_input()`, and the
stack applies its inbound or forward policy as always. A packet the offload forwards
(`esp_offloaded`) never gets there, so the stack's forward policy check (`__xfrm_policy_check()`,
what `ip_forward()` calls) runs on it before it is rewritten: the forward policy for the
interface's `if_id` must match the inner addresses and name this SA (its template: SPI, reqid,
mode, tunnel addresses), and the SA's own selector must match. For a road warrior that is "the
inner source address is the virtual IP this client was given". A packet it refuses is dropped
(`esp_policy_drop`). The software flowtable does less: it forwards a flow's packets from the xfrm
interface without any policy check.

Not the same as the stack:

- The outer packet doesn't pass netfilter, so a rule that drops ESP or UDP 4500 from some source
  isn't applied to packets of an established SA, and the outer connection's conntrack entry is
  only refreshed by what the router sends. Nor does it need the UDP socket strongSwan holds.
- The policy check sees no output interface, so a policy whose selector names one is matched as
  if the packet had none.
- Packets for the stack arrive one by one, without the GRO merging of xfrm's gro_cell.
- ingress hooks (tc, nftables netdev chains) on the xfrm interface don't see offloaded packets,
  as on the ports.
- xfrm's MIB counters (`/proc/net/xfrm_stat`, not built here) aren't kept; the SA's own
  (`replay`, `replay-window`, `integrity-failed`) are.
- Decryption runs on the core that receives (CPU0 with one receive group), not on an RPS core.

### ESP send fast path (experimental, off by default)

With `esp_fastpath_out=1`, a flow that nf_flowtable sends out of an xfrm interface is encrypted in
the receive path too, and leaves as ESP in UDP through the port the SA's peer is behind, instead
of going through the software flowtable, `xfrmi_xmit()`, the policy lookup, `xfrm_output()`,
`esp_output()` and `ip_output()`. The point is order as much as speed: the stack encrypts a
tunnel's packets on whatever cores RPS spreads the inner flows over, so their ESP sequence numbers
leave out of order and a peer with the default 32 packet replay window drops them. Here they are
numbered and sent one after the other on the core that receives.

```sh
echo 1 > /sys/module/octeon_offload/parameters/esp_fastpath_out   # 0 turns it off again
```

A switch of its own, independent of `esp_fastpath`, and it can be flipped at any time: while it
is off, flows out of an xfrm interface are refused (`refused_esp_off`) and offered again once it
is on; turned off, the flows already taken go back to the stack packet by packet
(`esp_out_punt_off`).

What is offloaded: IPv4 TCP and UDP flows received on a port (not ones that came out of a tunnel
here: `refused_esp_out`, as IPv6 and GRE), with or without NAT, whose packets fit the tunnel. The
SA is the one the stack would use: the first packet does `xfrmi_xmit()`'s policy lookup
(`xfrm_lookup_with_ifid()` with the interface's `if_id`, for the packet as it leaves after NAT),
and the flow keeps the bundle it returns (the SA and the outer packet's route), as a socket keeps
its route. Every packet checks it the way the stack checks a cached one (`xfrm_bundle_ok()`): it
is stale, and looked up again, once the SA is deleted, expired or replaced by a rekeyed one, a
policy changes, or a route does. Then, under the SA's lock and as `xfrm_output_one()`: state,
lifetime (`xfrm_state_check_expire()`), the sequence number from `x->replay.oseq`, and the byte,
packet and last-used counts. Both paths number an SA's packets from that one counter under that
one lock, and both hand the number to the SA's own `seqiv` transform to make the IV, so a number
or IV is never used twice whichever path a packet takes. The outer header is built as
`xfrm4_tunnel_encap_add()` builds it (DSCP and ECN from the inner packet, DF copied unless the SA
says otherwise, the route's TTL, an ID from the kernel's generator when DF is clear), the
trailer as `esp_output()`. The frame goes to the outer route's next hop, whose MAC address comes
from the neighbour table for every packet (a stale entry is put up for confirmation, as the
stack's output would).

Every reason not to do this is found before the sequence number is taken and before the packet
is touched, and the packet then goes to the stack as it was received. `esp_out_punt_*`:

| counter | left to the stack because |
| --- | --- |
| `off` | `esp_fastpath_out` was turned off after the flow was taken |
| `rt_stale` | the flow's route to the xfrm interface is stale (the stack then ends the flow) |
| `no_bundle` | the lookup gave no SA: no policy, no SA yet (the lookup asked strongSwan for one), a block policy; tried again after 100 ms |
| `dev` | the xfrm interface collects metadata, crosses namespaces or is in a VRF, or the SA has another `if_id` |
| `state` | the SA isn't valid any more, or is an inbound one |
| `mode` | not a single IPv4 tunnel mode SA |
| `encap` | not ESP in UDP |
| `algo`, `async`, `reqsize` | as for receive |
| `replay_mode` | ESN |
| `flags` | the SA has a mark, an output mark, TFC padding, device offload or a security context |
| `aevent` | something listens for xfrm replay events |
| `route` | the outer packet's route isn't unicast straight out of an Octeon port (a VLAN, PPPoE, bridge or bond on top is the stack's) |
| `neigh` | the next hop's MAC address isn't known yet |
| `room` | the buffer has no room for the headers in front or the trailer behind |
| `expired` | the SA's hard lifetime ran out with this packet |
| `seq` | the SA is within 65536 packets of its last sequence number |

and `esp_out_mtu`: the packet is bigger than the bundle's MTU (what `xfrmi_xmit()` checks), or the
outer packet than the route's or the port's. The stack then sends the ICMP "fragmentation
needed", or without DF fragments the outer packet; neither is done here. `esp_out_nomem`: no
memory to keep a bundle. `esp_out_fast` counts the packets sent, which also count as
`tx_packets` and `tx_bytes` (inner length) on the xfrm interface; `esp_out_crypto_err` and
`esp_out_tx_err` (PKO's queue is full) are drops after the sequence number was taken, counted as
`tx_errors` there.

Not the same as the stack:

- Neither the inner packet (`xfrm4_output()`'s POSTROUTING) nor the outer one (OUTPUT,
  POSTROUTING) passes netfilter, and the outer packet doesn't refresh the conntrack entry of the
  UDP 4500 connection or pass the port's qdisc, as with every offloaded flow.
- The policy lookup is done per flow and bundle, not per packet: a new policy or SA takes effect
  through the same staleness checks a connected socket relies on. The lookup is done again
  when a packet's DSCP or mark differs from the last one's (the outer route may depend on
  them), or the interface's `if_id` or link was changed.
- No ICMP and no fragmentation here (above), and nothing if PKO's queue is full: the packet is
  dropped, where the stack would queue it in the port's qdisc.
- Encryption runs on the core that receives.

`/proc/octeon_offload` also lists the flowtable bindings (`bound <device> <flowtable>`), and the
kernel log says how many flowtables a device is bound to after each bind and unbind: when fw4
reloads, nftables binds the new flowtable before it unbinds the old one, so "unbound" is the
last message, with "still bound to 1".

## Diagnostics

Two checks look for a receive buffer owned by the packet pool and the kernel at once, which is
the suspected cause of rare BUG()s in `eth_type_trans()` and transmit stalls under heavy forwarding:

- The kernel patch checks each parked pool skb before the receive path uses it. A bad one is
  logged (`RXGUARD`, first 20 only) and dropped, and counted in
  `/sys/module/octeon_ethernet/parameters/rx_bad_skb`. This check is always on.
- `kmod-octeon-offload` has two more parameters, both off by default: `pool_check=1` checks
  the pool skb of every received and forwarded packet, and `pool_audit_ms=<ms>` drains and checks
  the whole pool that often. While the pool is drained, input is dropped. Findings show up as
  `POOLDBG` lines in the kernel log and as `pooldbg_*` in `/proc/octeon_offload`.

```sh
echo 1 > /sys/module/octeon_offload/parameters/pool_check
echo 1000 > /sys/module/octeon_offload/parameters/pool_audit_ms
# or at load time: options octeon-offload pool_check=1 pool_audit_ms=1000   (in /etc/modules.conf)
```

GPL-2.0.
