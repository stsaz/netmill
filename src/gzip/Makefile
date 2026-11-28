# netmill: gzip module

MODS += gzip.$(SO)
FFPACK := $(ROOT_DIR)/ffpack
FFPACK_BIN := ffpack
LIBS3 += $(FFPACK_BIN)/libz-ffpack.$(SO)

%.o: $(NETMILL)/src/gzip/%.c
	$(C) $(CFLAGS) -I$(FFPACK) $< -o $@

gzip.$(SO): gzip.o | $(FFPACK_BIN)/libz-ffpack.$(SO)
	$(LINK) -shared $+ $(LINKFLAGS) $(LINK_RPATH_ORIGIN) -L$(FFPACK_BIN) -lz-ffpack -o $@


FFPACK_FLAGS := OS=$(OS) SYS=$(SYS) COMPILER=$(COMPILER) CPU=$(CPU)

$(FFPACK_BIN)/libz-ffpack.$(SO): $(FFPACK)/zlib/Makefile | $(FFPACK_BIN)
	$(MAKE)  -C $(FFPACK_BIN)  -f $(FFPACK)/zlib/Makefile  -I $(FFPACK)/zlib  FFPACK=$(FFPACK) $(FFPACK_FLAGS)

$(FFPACK_BIN):
	$(MKDIR) $@
