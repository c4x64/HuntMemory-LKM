CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -std=gnu11 -fPIC
LDFLAGS ?= -ldl -lpthread

TARGET_CTL = singularity_ctl
TARGET_CTL_PROC = singularity_ctl_proc
TARGET_LIB = libsingularity.so
SRC_CTL = singularity_user.c
SRC_CTL_PROC = singularity_ctl_proc.c
SRC_LIB = libsingularity.c
INCLUDE = -I../

all: $(TARGET_CTL) $(TARGET_CTL_PROC) $(TARGET_LIB)

$(TARGET_CTL): $(SRC_CTL)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< $(LDFLAGS)

$(TARGET_CTL_PROC): $(SRC_CTL_PROC)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< $(LDFLAGS)

$(TARGET_LIB): $(SRC_LIB)
	$(CC) $(CFLAGS) $(INCLUDE) -shared -o $@ $< $(LDFLAGS)

clean:
	rm -f $(TARGET_CTL) $(TARGET_CTL_PROC) $(TARGET_LIB)

install: $(TARGET_CTL) $(TARGET_CTL_PROC) $(TARGET_LIB)
	install -m 755 $(TARGET_CTL) /usr/local/bin/
	install -m 755 $(TARGET_CTL_PROC) /usr/local/bin/
	install -m 755 $(TARGET_LIB) /usr/local/lib/
	install -m 644 libsingularity.h /usr/local/include/

.PHONY: all clean install