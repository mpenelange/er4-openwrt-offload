# er4-openwrt-offload

Hardware flow offload for stock OpenWrt on the Ubiquiti EdgeRouter 4.

A small patch to the Octeon ethernet driver plus a kmod that forwards flows handed to it by
nf_flowtable (fw4 `flow_offloading_hw`). The kernel's vermagic stays the same as the official
release, so official packages and kmods still install.

Offloads IPv4/IPv6 TCP and UDP between the ethernet ports, IPv4 NAT, and single 802.1Q tags.
PPPoE, IPv6 NAT, tunnels and so on stay in the software path.

## Build

```sh
git clone --branch v25.12.6 https://github.com/openwrt/openwrt.git
cd openwrt
cp ../er4-openwrt-offload/patches/octeon-6.12/*.patch target/linux/octeon/patches-6.12/
cp -r ../er4-openwrt-offload/package/kernel/octeon-offload package/kernel/
sed -i '/^  DEVICE_DTS := cn7130_ubnt_edgerouter-4$/a\  CMDLINE += octeon_ethernet.receive_group_order=2' target/linux/octeon/image/Makefile
./scripts/feeds update -a && ./scripts/feeds install -a
curl -fLo .config https://downloads.openwrt.org/releases/25.12.6/targets/octeon/generic/config.buildinfo
echo CONFIG_PACKAGE_kmod-octeon-offload=y >> .config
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

The offload is safe on several cores at once: the counters are per CPU, and
`cvm_oct_offload_xmit()` sends under the same per-queue lock as `cvm_oct_xmit()`.

GPL-2.0.
