# OpenSSL

include ../config.mk

VER := 4.1.0
URL := https://github.com/openssl/openssl/releases/download/openssl-$(VER)/openssl-$(VER).tar.gz
PKG := $(NML_3PT)/openssl/$(notdir $(URL))
SHA1 := 44d07584cca891b042c38478255228ac4bd379a6
DIR := openssl-$(VER)
LIB := libssl.$(SO)
ifeq "$(OS)" "windows"
	LIB := libssl-4-x64.dll
else ifeq "$(SYS)" "linux"
	LIB := libssl.so.4
endif
ifeq "$(OS)" "linux"
	LINK_RPATH_ORIGIN_ESC := '-Wl,-rpath,\$$\$$ORIGIN'
endif

default: $(LIB)

# download
$(PKG):
	$(CURL) -o $@ $(URL)
	echo "$(SHA1) *$(PKG)" | $(SHA1SUM) -c -

# unpack
$(DIR): $(PKG)
	$(UNTAR_GZ) $<

# configure
CONFIGURE_FLAGS :=
ifneq "$(OS)" "apple"
	CONFIGURE_FLAGS := CC=clang
endif
ifeq "$(CPU)" "amd64"
	ifeq "$(SYS)" "android"
		CONFIGURE_FLAGS := android-x86_64
	else ifeq "$(OS)" "windows"
		CONFIGURE_FLAGS := mingw64 \
			CC="clang -target x86_64-w64-mingw32" \
			WINDRES=llvm-windres
	endif
else ifeq "$(CPU)" "arm64"
	ifeq "$(SYS)" "android"
		CONFIGURE_FLAGS := android-arm64
	else ifeq "$(OS)" "linux"
		CONFIGURE_FLAGS := linux-aarch64 \
			CC="clang -target aarch64-linux-gnu"
	endif
endif

ifneq "$(OS)" "apple"
	CONFIGURE_FLAGS += \
		AR=llvm-ar \
		RANLIB=llvm-ranlib \
		LDFLAGS="-fuse-ld=lld"
endif

# Reduce library size, keep only:
# * Protocol:     TLS 1.2/1.3
# * Key-exchange: ECDHE (curves: X25519, P-256, P-384)
# * Auth:         ECDSA, RSA
# * Encryption:   AES-GCM, CHACHA20-POLY1305 (AEAD)
# * Hash:         SHA-256, SHA-384
OPENSSL_NO_FLAGS := \
	no-tls1 no-tls1_1 \
	no-cms no-ocsp no-cmp no-http no-srp no-srtp no-quic no-dgram no-sock \
	no-comp no-legacy no-ssl-trace no-dso no-nextprotoneg \
	no-dh \
	no-rc4 no-rc2 no-des no-idea no-bf no-cast no-seed \
	no-md4 no-mdc2 no-rmd160 no-blake2 no-cmac no-siphash no-siv \
	no-sm2 no-sm3 no-sm4 no-whirlpool no-gost

$(DIR)/Makefile: | $(DIR)
	cd $(DIR) && ./Configure $(CONFIGURE_FLAGS) $(OPENSSL_NO_FLAGS)

# build
$(LIB): $(DIR)/Makefile
	cd $(DIR) && SOURCE_DATE_EPOCH=0 $(MAKE) LDFLAGS="$(LINK_RPATH_ORIGIN_ESC) $(LINKFLAGS_USER)" || true
	cd $(DIR) && SOURCE_DATE_EPOCH=0 $(MAKE) LDFLAGS="$(LINK_RPATH_ORIGIN_ESC) $(LINKFLAGS_USER)" $@
ifeq "$(OS)" "windows"
	cd $(DIR) && $(STRIP) libcrypto-4-x64.dll libssl-4-x64.dll
	cd $(DIR) && mv libcrypto-4-x64.dll libssl-4-x64.dll ..
else ifeq "$(SYS)" "linux"
	cd $(DIR) && $(STRIP) libcrypto.so.4 libssl.so.4
	cd $(DIR) && mv libcrypto.so libssl.so libcrypto.so.4 libssl.so.4 ..
else ifeq "$(OS)" "apple"
	cd $(DIR) && install_name_tool -id @loader_path/libssl.dylib libssl.dylib
	cd $(DIR) && install_name_tool -id @loader_path/libcrypto.dylib libcrypto.dylib
	cd $(DIR) && install_name_tool -change /usr/local/lib/libcrypto.4.dylib @loader_path/libcrypto.dylib libssl.dylib
	cd $(DIR) && install_name_tool -change /usr/local/lib/libssl.4.dylib @loader_path/libssl.dylib libcrypto.dylib
	cd $(DIR) && $(STRIP) -x libcrypto.dylib libssl.dylib
	cd $(DIR) && mv libcrypto.dylib libssl.dylib libcrypto.4.dylib libssl.4.dylib ..
else
	cd $(DIR) && $(STRIP) libcrypto.$(SO) libssl.$(SO)
	cd $(DIR) && mv libcrypto.$(SO) libssl.$(SO) ..
endif
