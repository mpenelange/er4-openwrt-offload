# Build

CI (`.github/workflows/`) splits the slow part from the fast one:

- `image.yml` builds the base: OpenWrt from source with patches 703 and 704 (hours), and its ImageBuilder.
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
git clone --branch v25.12.7 https://github.com/openwrt/openwrt.git
cd openwrt
cp ../er4-openwrt-offload/patches/octeon-6.12/*.patch target/linux/octeon/patches-6.12/
./scripts/feeds update -a && ./scripts/feeds install -a
curl -fLo .config https://downloads.openwrt.org/releases/25.12.7/targets/octeon/generic/config.buildinfo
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

The kmods, with the official SDK (`openwrt-sdk-25.12.7-octeon-generic_*.tar.zst`): the SDK's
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
