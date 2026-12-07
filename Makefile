# UStack build system (libustack.so, examples, unit tests, and benchmarks)
# Pass RTE_SDK=/path/to/dpdk-19.08.2 when building outside a DPDK source tree.
RTE_SDK ?= $(abspath ../../..)
DPDK_BUILD ?= $(CURDIR)/build-dpdk-pic
CC ?= gcc
CPPFLAGS += -D_GNU_SOURCE -DALLOW_EXPERIMENTAL_API -Iinclude -Isrc -I$(DPDK_BUILD)/include -include rte_config.h
# 跨文件内联及启动时 TLS 寻址；库由 LD_PRELOAD 或程序启动时链接加载。
CFLAGS += -flto -fno-semantic-interposition -ftls-model=initial-exec -O3 -g -std=gnu11 -fPIC -fcommon -march=native -Wall -Wextra -Wno-address-of-packed-member -Werror
DPDK_LIBS = -Wl,--whole-archive -lrte_pmd_af_packet -lrte_pmd_virtio -lrte_bus_vdev -lrte_bus_pci -lrte_mempool_ring -Wl,--no-whole-archive \
 -Wl,--start-group -lrte_ethdev -lrte_mbuf -lrte_mempool -lrte_ring -lrte_net -lrte_pci -lrte_kvargs -lrte_eal -Wl,--end-group
SOURCES = src/config.c src/owner.c src/runtime.c src/dpdk_io.c src/packet.c src/tcp.c src/tcp_wire.c src/tcp_buffer.c src/congestion.c src/udp.c src/socket.c src/sockopt.c src/readiness.c src/preload.c
OBJECTS = $(SOURCES:src/%.c=build/%.o) build/af_xdp_driver.o build/packet_gso_driver.o
EXAMPLES = tcp_server tcp_client tcp_client_multi tcp_client_epoll udp_server udp_client
EXAMPLE_BINS = $(addprefix build/,$(EXAMPLES))
KERNEL_EXAMPLE_BINS = $(addprefix build/kernel/,$(EXAMPLES))
EXAMPLE_FLAGS = -D_GNU_SOURCE -std=gnu11 -g -O2 -Wall -Wextra -Werror -Iinclude

# 离线协议测试替代配置和设备入口；只影响测试链接，不改变 libustack.so。
# 替身命名为 __wrap_us_*，避免与真实实现争用 clangd 的同名符号索引。
PROTOCOL_TEST_WRAPS = us_config_default_path us_config_load us_dpdk_start us_dpdk_offloads \
 us_frame_sendv us_tx_data_alloc us_tx_data_free us_dpdk_receive us_dpdk_flush us_dpdk_stop us_frame_send
PROTOCOL_TEST_LDFLAGS = $(foreach symbol,$(PROTOCOL_TEST_WRAPS),-Wl,--wrap=$(symbol))
IO_TEST_LDFLAGS = -Wl,--wrap=us_network_input,--wrap=us_network_input_checked

.PHONY: all clean check dpdk-pic compile-db kernel-examples iperf3
all: libustack.so $(EXAMPLE_BINS) build/test_socket build/bench_net build/bench_redis_get
kernel-examples: $(KERNEL_EXAMPLE_BINS)
iperf3: build/iperf3
build/iperf3: third_party/iperf-3.14.tar.gz | build
	mkdir -p build/iperf3-src
	tar -xzf $< -C build/iperf3-src --strip-components=1
	cd build/iperf3-src && CFLAGS='-g -O2 -Wall' ./configure --disable-shared --enable-static --without-openssl --without-sctp
	$(MAKE) -C build/iperf3-src -j4
	cp build/iperf3-src/src/iperf3 $@
build:
	mkdir -p $@
build/kernel: | build
	mkdir -p $@
build/%.o: src/%.c src/internal.h src/owner.h src/dpdk_io.h src/buffer.h include/ustack.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@
build/af_xdp_driver.c: tools/prepare_af_xdp.py $(RTE_SDK)/drivers/net/af_xdp/rte_eth_af_xdp.c | build
	python3 $< $(RTE_SDK)/drivers/net/af_xdp/rte_eth_af_xdp.c $@
build/af_xdp_driver.o: build/af_xdp_driver.c src/dpdk_io.h $(RTE_SDK)/drivers/net/af_xdp/af_xdp_deps.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wno-error -I$(RTE_SDK)/drivers/net/af_xdp -MMD -MP -c $< -o $@
# 私有 GSO PMD 只生成到 build/，共享 DPDK SDK 不修改。
build/packet_gso_driver.c: tools/prepare_packet_gso.py $(RTE_SDK)/drivers/net/af_packet/rte_eth_af_packet.c | build
	python3 $< $(RTE_SDK)/drivers/net/af_packet/rte_eth_af_packet.c $@
build/packet_gso_driver.o: build/packet_gso_driver.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@
libustack.so: $(OBJECTS) exports.map
	$(CC) -flto -O3 -shared -Wl,-z,defs -Wl,--exclude-libs,ALL -Wl,--version-script=exports.map -o $@ $(OBJECTS) -L$(DPDK_BUILD)/lib $(DPDK_LIBS) -lbpf -lelf -pthread -ldl -lnuma -lrt -lm
$(EXAMPLE_BINS): build/%: examples/%.c examples/example_common.c examples/example_common.h include/ustack.h libustack.so | build
	$(CC) $(EXAMPLE_FLAGS) -DEXAMPLE_USE_USTACK $< examples/example_common.c -L. -lustack -Wl,-rpath,'$$ORIGIN/..' -pthread -o $@
$(KERNEL_EXAMPLE_BINS): build/kernel/%: examples/%.c examples/example_common.c examples/example_common.h | build/kernel
	$(CC) $(EXAMPLE_FLAGS) $< examples/example_common.c -pthread -o $@
build/test_socket: tests/test_socket.c include/ustack.h libustack.so | build
	$(CC) -D_GNU_SOURCE -std=gnu11 -g -O2 -Wall -Wextra -Werror -Iinclude $< -L. -lustack -Wl,-rpath,'$$ORIGIN/..' -pthread -o $@
build/test_congestion: tests/test_congestion.c src/congestion.c src/internal.h | build
	$(CC) -D_GNU_SOURCE -std=gnu11 -g -Wall -Wextra -Iinclude -Isrc tests/test_congestion.c src/congestion.c -o $@ -Wl,--wrap=us_trace
# 三套测试共用真实协议核心，各自只替换测试所需的设备/时钟入口。
PROTOCOL_TEST_CORE = src/owner.c src/runtime.c src/packet.c src/tcp_wire.c src/tcp.c \
 src/tcp_buffer.c src/congestion.c src/udp.c src/socket.c src/sockopt.c src/readiness.c
PROTOCOL_TEST_HEADERS = src/internal.h src/tcp_wire.h src/config.h src/owner.h \
 src/dpdk_io.h src/buffer.h include/ustack.h
PROTOCOL_TEST_BINS = build/test_protocol build/test_readiness build/test_socket_compat
build/test_protocol: TEST_CLOCK_WRAP = -Wl,--wrap=us_protocol_now
$(PROTOCOL_TEST_BINS): build/%: tests/%.c $(PROTOCOL_TEST_CORE) $(PROTOCOL_TEST_HEADERS) | build
	$(CC) -D_GNU_SOURCE -std=gnu11 -g -O1 -Wall -Wextra -Werror -Iinclude -Isrc $< \
	 $(PROTOCOL_TEST_CORE) -pthread -o $@ $(PROTOCOL_TEST_LDFLAGS) $(TEST_CLOCK_WRAP)
build/bench_net: tests/bench_net.c | build
	$(CC) -std=gnu11 -O2 -g -Wall -Wextra -Werror $< -o $@
build/bench_redis_get: tests/bench_redis_get.c | build
	$(CC) -std=gnu11 -O2 -g -Wall -Wextra -Werror $< -o $@
build/test_io: tests/test_io.c src/dpdk_io.c src/internal.h src/owner.h src/dpdk_io.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_io.c -o $@ -L$(DPDK_BUILD)/lib $(DPDK_LIBS) -pthread -ldl -lnuma -lrt -lm $(IO_TEST_LDFLAGS)
build/test_buffer: tests/test_buffer.c src/buffer.h | build
	$(CC) -std=gnu11 -O3 -g -Wall -Wextra -Werror -Isrc $< -o $@
build/test_config: tests/test_config.c src/config.c src/config.h | build
	$(CC) -D_GNU_SOURCE -std=gnu11 -g -Wall -Wextra -Werror -Isrc $(filter %.c,$^) -o $@
build/test_packet_gso: tests/test_packet_gso.c build/packet_gso_driver.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_packet_gso.c -o $@ -L$(DPDK_BUILD)/lib $(DPDK_LIBS) -pthread -ldl -lnuma -lrt -lm
check: build/test_packet_gso build/test_config build/test_congestion build/test_protocol build/test_readiness build/test_socket_compat build/test_io build/test_buffer
	./build/test_packet_gso
	./build/test_config
	./build/test_congestion
	./build/test_protocol
	./build/test_readiness
	./build/test_socket_compat
	./build/test_io
	./build/test_io 128
	./build/test_buffer
dpdk-pic:
	$(MAKE) -C $(RTE_SDK) config T=x86_64-native-linux-gcc O=$(DPDK_BUILD)
	python3 tools/configure_dpdk.py $(DPDK_BUILD)/.config
	$(MAKE) -C $(RTE_SDK) -j4 O=$(DPDK_BUILD) EXTRA_CFLAGS="-fPIC -fcommon -Wno-error" lib_sub
	$(MAKE) -C $(RTE_SDK) -j4 O=$(DPDK_BUILD) EXTRA_CFLAGS="-fPIC -fcommon -Wno-error" buildtools_sub
	$(MAKE) -C $(RTE_SDK) -j4 O=$(DPDK_BUILD) EXTRA_CFLAGS="-fPIC -fcommon -Wno-error" drivers_sub
compile-db:
	python3 tools/compile_commands.py "$(CC)" "$(CPPFLAGS) $(CFLAGS)" "$(RTE_SDK)"
clean:
	rm -f build/af_xdp_driver.c build/packet_gso_driver.c
	rm -f build/*.o build/*.d $(EXAMPLE_BINS) $(KERNEL_EXAMPLE_BINS) build/echo_server build/client build/test_config build/test_congestion build/test_protocol build/test_readiness build/test_socket_compat build/test_socket build/test_io build/test_buffer build/test_packet_gso build/bench_net build/bench_redis_get libustack.so
-include $(OBJECTS:.o=.d)
