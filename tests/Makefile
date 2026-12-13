CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -std=gnu11 -fPIC
LDFLAGS ?= -shared -ldl -lpthread

TARGET_LIB = libtest_singularity.so
TARGET_TEST = test_userspace
TARGET_INTEGRATION = test_integration
TARGET_LIB_TEST = test_libsingularity
TARGET_ALL_SURFACES = test_all_surfaces
SRC_LIB = test_lib.c
SRC_TEST = test_userspace.c
SRC_INTEGRATION = test_integration.c
SRC_LIB_TEST = test_libsingularity.c
SRC_ALL_SURFACES = test_all_surfaces.c
INCLUDE = -I../ -I../userspace

all: $(TARGET_LIB) $(TARGET_TEST) $(TARGET_INTEGRATION) $(TARGET_LIB_TEST) $(TARGET_ALL_SURFACES)

$(TARGET_LIB): $(SRC_LIB)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< $(LDFLAGS)

$(TARGET_TEST): $(SRC_TEST)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< -lpthread

$(TARGET_INTEGRATION): $(SRC_INTEGRATION)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< -ldl -lpthread

$(TARGET_LIB_TEST): $(SRC_LIB_TEST)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< -L../userspace -lsingularity -lpthread

$(TARGET_ALL_SURFACES): $(SRC_ALL_SURFACES)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $<

clean:
	rm -f $(TARGET_LIB) $(TARGET_TEST) $(TARGET_INTEGRATION) $(TARGET_LIB_TEST) $(TARGET_ALL_SURFACES)

install: $(TARGET_LIB)
	install -m 755 $(TARGET_LIB) /usr/local/lib/

.PHONY: all clean install