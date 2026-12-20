include $(TOPDIR)/rules.mk

PKG_NAME:=leigod-oss-core
PKG_VERSION:=2.5.5
PKG_RELEASE:=1

PKG_LICENSE:=Apache-2.0

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1

GO_PKG:=github.com/leigod-oss/leigod-oss-core
GO_PKG_LDFLAGS:=-s -w
GO_PKG_LDFLAGS_X:=main.version=v$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/leigod-oss-core
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Open-source TPROXY core & 5438 bridge for Leigod Accelerator
  URL:=https://github.com/leigod-oss/leigod-oss-core
  DEPENDS:=$(GO_ARCH_DEPENDS)
endef

define Package/leigod-oss-core/description
  Lightweight zero-dependency open-source TPROXY core and 5438 protocol bridge
  for Leigod Accelerator on OpenWrt / Linux.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(CURDIR)/go.mod $(CURDIR)/*.go $(PKG_BUILD_DIR)/
endef

$(eval $(call GoBinPackage,leigod-oss-core))
$(eval $(call BuildPackage,leigod-oss-core))
