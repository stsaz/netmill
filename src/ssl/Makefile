# netmill: SSL module

MODS += ssl.$(SO)
NML_3PT_BIN := 3pt
SSL_LINKFLAGS := $(LINKFLAGS) -L$(NML_3PT_BIN)
ifeq "$(OS)" "windows"
	SSL_LINKFLAGS += -lssl-4-x64 -lcrypto-4-x64
	LIBS3 += \
		$(NML_3PT_BIN)/libssl-4-x64.$(SO) \
		$(NML_3PT_BIN)/libcrypto-4-x64.$(SO)
	OPENSSL_SO := $(NML_3PT_BIN)/libssl-4-x64.$(SO)

else ifeq "$(SYS)" "android"
	SSL_LINKFLAGS += -lssl -lcrypto
	LIBS3 += \
		$(NML_3PT_BIN)/libssl.$(SO) \
		$(NML_3PT_BIN)/libcrypto.$(SO)
	OPENSSL_SO := $(NML_3PT_BIN)/libssl.$(SO)

else
	SSL_LINKFLAGS += -lssl -lcrypto
	LIBS3 += \
		$(NML_3PT_BIN)/libssl.$(SO).4 \
		$(NML_3PT_BIN)/libcrypto.$(SO).4
	OPENSSL_SO := $(NML_3PT_BIN)/libssl.$(SO).4
endif

CFLAGS_OPENSSL := $(CFLAGS) -Wno-deprecated-declarations \
	-I$(NML_3PT_BIN)/openssl-4.1.0/include

ffssl.o: $(NETMILL)/src/util/ffssl.c
	$(C) $(CFLAGS_OPENSSL) $< -o $@

%.o: $(NETMILL)/src/ssl/%.c
	$(C) $(CFLAGS) $< -o $@

ssl.$(SO): ssl.o \
		cert.o \
		ffssl.o | $(OPENSSL_SO)
	$(LINK) -shared $+ $(SSL_LINKFLAGS) $(LINK_RPATH_ORIGIN) -o $@


NML_3PT_FLAGS := OS=$(OS) SYS=$(SYS) COMPILER=$(COMPILER) CPU=$(CPU)
ifneq "$(SYS)" "android"
	NML_3PT_FLAGS += LINKFLAGS_USER='-fuse-ld=lld'
endif

$(OPENSSL_SO): $(NETMILL)/3pt/openssl/Makefile | $(NML_3PT_BIN)
	$(MAKE)  -C $(NML_3PT_BIN)  -f $(NETMILL)/3pt/openssl/Makefile  -I $(NETMILL)/3pt/openssl  NML_3PT=$(NETMILL)/3pt $(NML_3PT_FLAGS)

$(NML_3PT_BIN):
	$(MKDIR) $@
