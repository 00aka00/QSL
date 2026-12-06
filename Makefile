# QSL build: qsl-exec (the runtime, src/) and qsl (the command, cli/).
#   make test               Linux host + aarch64 (qemu-user) self-tests
#   make test-distro        Alpine Linux: shell, apk, Python (needs network)
#   make test-distro DISTRO=ubuntu   Ubuntu 24.04: bash, apt-get install (slow)
#   make qnx ARCH=aarch64le QNX target build (source qnxsdp-env.sh first)
#   make test-qnx           the self-tests on a QNX target over ssh
#                           (tools/qnx-test.sh; a VM: tools/qnx-vm.sh)
#   make test-distro-qnx    test-distro on the QNX target (DISTRO=...)

SRCS   := $(wildcard src/*.c src/*.S)
HDRS   := $(wildcard src/*.h src/arch/*.h)
CLI    := $(wildcard cli/*.c)
CFLAGS := -std=gnu11 -O2 -g -Wall -Wextra -Wno-unused-parameter
WERROR ?= -Werror
ARCH   ?= aarch64le
XCC_A64 ?= aarch64-linux-gnu-gcc

HOST := build/host
A64  := build/linux-aarch64
QNX  := build/qnx-$(ARCH)
GEN  := build/gen

.PHONY: all test test-host test-aarch64 test-distro qnx test-qnx test-distro-qnx demo clean
all: $(HOST)/qsl-exec $(HOST)/qsl

# cli/systemctl.sh, as a C string for qsl to put into distributions
$(GEN)/systemctl.inc: cli/systemctl.sh
	@mkdir -p $(@D)
	sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/"/' -e 's/$$/\\n"/' $< > $@

# ---- Linux x86_64 host: loader checks in native mode ----------------------
$(HOST)/qsl-exec: $(SRCS) $(HDRS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(WERROR) -fPIE -pie -o $@ $(SRCS)

$(HOST)/qsl: $(CLI) cli/cli.h $(GEN)/systemctl.inc
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(WERROR) -I$(GEN) -o $@ $(CLI)

$(HOST)/hello-static: tests/guest/hello.c
	@mkdir -p $(@D)
	$(CC) -O2 -static -o $@ $<

$(HOST)/hello-static-pie: tests/guest/hello.c
	@mkdir -p $(@D)
	$(CC) -O2 -static-pie -fPIE -o $@ $<

test-host: $(HOST)/qsl-exec $(HOST)/qsl $(HOST)/hello-static $(HOST)/hello-static-pie
	sh tests/run.sh host

# ---- Linux aarch64 under qemu-user: the real patch + trap + dispatch path --
$(A64)/qsl-exec: $(SRCS) $(HDRS)
	@mkdir -p $(@D)
	$(XCC_A64) $(CFLAGS) $(WERROR) -fPIE -static-pie -o $@ $(SRCS)

$(A64)/qsl: $(CLI) cli/cli.h $(GEN)/systemctl.inc
	@mkdir -p $(@D)
	$(XCC_A64) $(CFLAGS) $(WERROR) -I$(GEN) -static -o $@ $(CLI)

$(A64)/%-static: tests/guest/%.c
	@mkdir -p $(@D)
	$(XCC_A64) -O2 -static -pthread -o $@ $<

$(A64)/%-static-pie: tests/guest/%.c
	@mkdir -p $(@D)
	$(XCC_A64) -O2 -static-pie -fPIE -pthread -o $@ $<

$(A64)/%-dynamic: tests/guest/%.c
	@mkdir -p $(@D)
	$(XCC_A64) -O2 -pthread -o $@ $<

GUESTS := hello-static hello-static-pie hello-dynamic proc-static proc-dynamic pty-static procfs-static events-static ipc-static fs-static mem-static net-static calls-static stress-static kern-static bench-static
test-aarch64: $(A64)/qsl-exec $(A64)/qsl $(addprefix $(A64)/,$(GUESTS))
	sh tests/hostile-tar.sh $(A64)/hostile.tar
	sh tests/run.sh aarch64

test: test-host test-aarch64

DISTRO ?= alpine
test-distro: $(A64)/qsl-exec $(A64)/qsl
	sh tests/distro.sh $(DISTRO)

# ---- QNX target -------------------------------------------------------------
# -pie keeps qsl-exec away from the low addresses non-PIE Linux programs need.
# Sockets live in libsocket, inotify in libfsnotify: loaded when first used
# (src/hostlib.c), so that programs which need neither start faster.
ifeq ($(ARCH),aarch64le)
QNX_LIBS := -Wl,--as-needed,-Bstatic,-lgcc,-Bdynamic
else
QNX_LIBS := -lsocket -lfsnotify
endif
$(QNX)/qsl-exec: $(SRCS) $(HDRS)
	@mkdir -p $(@D)
	qcc -Vgcc_nto$(ARCH) $(CFLAGS) $(WERROR) -fPIE -pie -o $@ $(SRCS) $(QNX_LIBS)

$(QNX)/qsl: $(CLI) cli/cli.h $(GEN)/systemctl.inc
	@mkdir -p $(@D)
	qcc -Vgcc_nto$(ARCH) $(CFLAGS) $(WERROR) -I$(GEN) -o $@ $(CLI)

qnx: $(QNX)/qsl-exec $(QNX)/qsl

test-qnx: qnx $(addprefix $(A64)/,$(GUESTS))
	sh tools/qnx-test.sh $(QNX) $(A64) $(GUESTS)

test-distro-qnx: qnx
	sh tools/qnx-test.sh --distro $(DISTRO) $(QNX)

# ---- the real-time isolation demo (demo/rt-isolation.sh) ---------------------
#   make demo      rtprobe (native QNX), rtspin and secprobe (Linux) next to qsl-exec
$(QNX)/rtprobe: demo/rtprobe.c
	@mkdir -p $(@D)
	qcc -Vgcc_nto$(ARCH) $(CFLAGS) $(WERROR) -o $@ $<

$(QNX)/rtspin: demo/rtspin.c
	@mkdir -p $(@D)
	$(XCC_A64) -O2 -static -pthread -o $@ $<

$(QNX)/secprobe: demo/secprobe.c
	@mkdir -p $(@D)
	$(XCC_A64) -O2 -static -o $@ $<

$(QNX)/rtpole: demo/rtpole.c
	@mkdir -p $(@D)
	qcc -Vgcc_nto$(ARCH) $(CFLAGS) $(WERROR) -o $@ $< -lm

demo: qnx $(QNX)/rtprobe $(QNX)/rtpole $(QNX)/rtspin $(QNX)/secprobe
	cp demo/rt-isolation.sh demo/rt-pole.sh demo/secpol.sh $(QNX)/

clean:
	rm -rf build
