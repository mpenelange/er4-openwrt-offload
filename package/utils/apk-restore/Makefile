include $(TOPDIR)/rules.mk

PKG_NAME:=apk-restore
PKG_VERSION:=1
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/apk-restore
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Install the packages added with apk again after a sysupgrade
  PKGARCH:=all
endef

define Package/apk-restore/description
 A sysupgrade keeps the settings but not the packages added with apk. This
 saves their names with the settings (those /etc/apk/world asks for beyond
 the image's own) and, on the first boot of the new image, installs them
 again from the feeds, as built for the new release.
endef

define Build/Compile
endef

define Package/apk-restore/install
	$(INSTALL_DIR) $(1)/lib/upgrade $(1)/etc/init.d
	$(INSTALL_DATA) ./files/apk-restore.sh $(1)/lib/upgrade/apk-restore.sh
	$(INSTALL_BIN) ./files/apk-restore.init $(1)/etc/init.d/apk-restore
endef

$(eval $(call BuildPackage,apk-restore))
