# netmill: SSL module

MODS += ssl.$(SO)
CFLAGS_OPENSSL := $(CFLAGS) -Wno-deprecated-declarations \
	-I$(NETMILL)/3pt/_$(OS)-$(CPU)/openssl-4.1.0/include
SSL_LINKFLAGS := $(LINKFLAGS)
ifeq "$(OS)" "linux"
	SSL_LINKFLAGS += -L$(NETMILL)/3pt/_$(OS)-$(CPU) -lssl -lcrypto
else
	SSL_LINKFLAGS += -L$(NETMILL)/3pt/_$(OS)-$(CPU) -lssl-4-x64 -lcrypto-4-x64
	LIBS3 += \
		$(NETMILL)/3pt/_$(OS)-$(CPU)/libssl-4-x64.dll \
		$(NETMILL)/3pt/_$(OS)-$(CPU)/libcrypto-4-x64.dll
endif

ffssl.o: $(NETMILL)/src/util/ffssl.c
	$(C) $(CFLAGS_OPENSSL) $< -o $@

%.o: $(NETMILL)/src/ssl/%.c
	$(C) $(CFLAGS) $< -o $@

ssl.$(SO): ssl.o \
		cert.o \
		ffssl.o
	$(LINK) -shared $+ $(SSL_LINKFLAGS) -o $@
