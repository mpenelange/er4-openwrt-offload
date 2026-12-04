# er4-openwrt-offload

Hardware flow offload for stock OpenWrt on the Ubiquiti EdgeRouter 4: two small kernel patches and
a kmod that forwards the flows nf_flowtable hands it (fw4 `flow_offloading_hw`), plus an optional
IPsec fast path. The kernel stays compatible with the official release, so official packages and
kmods still install. To use it, flash the sysupgrade image from the newest `openwrt-<version>`
[release](../../releases).

Documentation is in [docs/](docs/):

- [Install](docs/install.md): images, upgrading, the kmod feed
- [What is offloaded](docs/protocols.md): TCP/UDP, NAT, VLAN, PPPoE, GRE, bonding
- [Using the other cores](docs/multicore.md)
- [IPsec](docs/ipsec.md): AES on the crypto unit, the ESP fast paths
- [Patch 704](docs/pko-queue-mode.md): the fix for transmit stalls on the CN70XX
- [Diagnostics](docs/diagnostics.md)
- [Build](docs/build.md)
