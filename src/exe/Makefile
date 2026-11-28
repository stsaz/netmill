# netmill executor

%.o: $(NETMILL)/src/exe/%.c
	$(C) $(CFLAGS) $< -o $@

ifeq "$(OS)" "windows"
EXE_COFF := exe.coff
endif
exe.coff: $(NETMILL)/res/exe.rc \
		$(NETMILL)/res/exe.manifest \
		$(NETMILL)/res/netmill.ico
	$(WINDRES) $< $@

$(EXE): main.o \
		$(EXE_COFF) \
		libnetmill.$(SO)
	$(LINK) $+ $(LINKFLAGS) $(LINK_RPATH_ORIGIN) $(LINK_PTHREAD) $(LINK_DL) -o $@
