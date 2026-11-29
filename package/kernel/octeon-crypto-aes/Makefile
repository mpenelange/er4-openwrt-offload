# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=octeon-crypto-aes
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

# No KCONFIG on purpose: the modules build against the stock kernel config,
# so the vermagic stays that of the official kmods.
#
# gcm (for the rfc4106 template) and seqiv are what ESP with AES-GCM needs on
# top of this; kmod-ipsec itself only pulls the CBC/HMAC side.
define KernelPackage/octeon-crypto-aes
  SUBMENU:=Cryptographic API modules
  TITLE:=AES, AES-CBC/CTR/GCM on the Octeon crypto unit
  DEPENDS:=@TARGET_octeon +kmod-crypto-aead +kmod-crypto-gcm +kmod-crypto-seqiv
  FILES:=$(PKG_BUILD_DIR)/octeon-crypto-aes.ko
  AUTOLOAD:=$(call AutoLoad,09,octeon-crypto-aes)
endef

define KernelPackage/octeon-crypto-aes/description
  Registers aes, cbc(aes), ctr(aes) and gcm(aes) on the Octeon cores' COP2
  AES and GF(2^128) multiply units, above the generic C code, so IPsec
  (ESP with AES-CBC or AES-GCM) uses them without configuration.
  rfc4106(gcm(aes)) comes from the kernel's template over gcm(aes).
endef

define KernelPackage/octeon-crypto-aes-test
  SUBMENU:=Cryptographic API modules
  TITLE:=Tests for octeon-crypto-aes
  DEPENDS:=+kmod-octeon-crypto-aes +kmod-crypto-cbc
  FILES:=$(PKG_BUILD_DIR)/octeon-crypto-aes-test.ko
endef

define KernelPackage/octeon-crypto-aes-test/description
  Not loaded at boot. Run octeon-crypto-aes-test: known-answer vectors and
  random comparisons with the generic drivers, results in dmesg.
endef

define KernelPackage/octeon-crypto-aes-test/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/octeon-crypto-aes-test.sh $(1)/usr/sbin/octeon-crypto-aes-test
endef

define Build/Compile
	+$(KERNEL_MAKE) M=$(PKG_BUILD_DIR) modules
endef

$(eval $(call KernelPackage,octeon-crypto-aes))
$(eval $(call KernelPackage,octeon-crypto-aes-test))
