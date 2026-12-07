# UStack 架构设计文档

本文档阐述 UStack 用户态协议栈的分层架构、单线程运行模型、核心数据结构以及关键协议机制的实现细节。

---

## 1. 设计目标与定位

UStack 将完整的 TCP/IPv4/UDP 协议栈下沉至用户态并封装为共享库 `libustack.so`，核心设计原则包括：

1. **零源码侵入**：通过 `LD_PRELOAD` 透明拦截标准 POSIX Socket 与 I/O 多路复用接口，现有网络应用（Redis、Nginx、iperf3、aioquic 等）无需重新编译或适配私有 API 即可运行。
2. **零锁低延迟路径**：采用 Single-Owner（单线程独占 / Run-to-Completion）执行模型，消除后台协议线程、互斥锁及跨核队列同步带来的尾延迟抖动。
3. **协议规范与性能并重**：严格遵循 RFC 793 / 7323 / 6298 / 6582 / 5961，同时在热路径引入静态对象池、向量直写、O(1) 流缓存、64 位软件校验和及 TSO/LRO/共享 `mbuf` 零拷贝优化。
4. **通用数据面抽象**：协议层与 DPDK 设备层通过 `dpdk_io.h` 彻底解耦，同一底层收发框架可复用支撑 TCP、UDP 及用户态 RoCEv2 响应器。

---

## 2. 五层模块架构

| 层级 | 对应源码 | 核心职责 |
| --- | --- | --- |
| **L1 拦截与隔离层** | `preload.c`、`owner.c` | 拦截 libc 网络系统调用；基于 64KB 原子位图 `fd_roles[]` 分流托管 fd 与原生内核 fd，隔离后台线程误入与 `fork()` 子进程冲突 |
| **L2 接口与事件层** | `socket.c`、`sockopt.c`、`readiness.c` | 实现阻塞/`EAGAIN`、短读短写、`writev` 零中间拷贝直写、`setsockopt/getsockopt/TCP_INFO`；提供混合 `epoll / poll / select` 引擎与 O(1) 双向就绪队列 |
| **L3 运行时调度层** | `runtime.c`、`config.c` | 维护全局 `us_step()` 单轮驱动循环、启动期 `ustack.conf` 路径锁定、内核 `eventfd` 占位分配与延迟连接回收 |
| **L4 协议核心层** | `tcp.c`、`tcp_buffer.c`、`congestion.c`、`tcp_wire.c`、`udp.c`、`packet.c` | 实现 TCP 11 状态机、收发/乱序缓冲、NewReno 拥塞控制与动态 RTO、TCP 选项编解码、UDP 报文队列、IPv4/ARP/ICMP 与 64 位反码校验和 |
| **L5 设备与内存层** | `dpdk_io.c` | 封装 DPDK EAL、批量收发（`burst=64`）、多后端适配（`af_xdp` / `packet_gso` / `af_packet` / `virtio_user`）、硬件卸载协商与 `indirect mbuf` 零拷贝 |

---

## 3. Single-Owner 运行模型与 `us_step()` 调度

UStack 不创建独立后台协议线程。首次调用 `ustack_init()` / `socket()` / `epoll_create()` 的线程即锁定为协议栈唯一所属线程（Owner Thread），其他线程访问托管 fd 将直接返回 `EPERM`，访问普通文件/管道 fd 则零锁透传至 Linux 内核。

当应用调用 `epoll_wait()`、`poll()` 或阻塞式 `recv / send / accept / connect` 时，在等待循环中同步推进 `us_step()`：

```text
Application enters epoll_wait() / poll() / blocking I/O
   │
   └──▶ us_step():
          1. us_dpdk_receive() : 批量从网卡拉取最多 64 帧 → packet.c 解封装分发
                                 → tcp.c / udp.c 写入接收缓冲并经 us_event_notify() 挂入就绪队列
          2. Per-socket tick   : 遍历活跃连接执行 us_tcp_tick() / us_udp_tick()
                                 → 生命周期超时检查 / ARP 解析 / 优先重传 / 按窗发送 / 补发纯 ACK / 探测
                                 → 回收满足 app_closed && US_CLOSED 的连接对象
          3. us_dpdk_flush()   : 将本轮暂存的待发帧批量提交网卡 TX 队列
   │
   └──▶ 若就绪队列非空或原生内核 fd 就绪，立即返回应用层执行内存读写
```

### 关键并发与系统兼容机制

1. **内核 `eventfd` 占位机制（`runtime.c:us_alloc_socket`）**：
   每个用户态 socket 创建时均申请一个非阻塞 Linux `eventfd` 作为真实 fd 编号，确保用户态网络 fd 永远不会与进程打开的磁盘文件、日志文件或管道产生编号碰撞，且天然支持 `dup / dup2 / fcntl`。
2. **线程本地递归保护（`_Thread_local int us_internal`）**：
   DPDK EAL 及虚拟驱动初始化内部会调用 `socket()` / `ioctl()` 等 libc 函数。协议栈内部执行路径通过递增 `us_internal` 标记使 `preload.c` 直接透传原生 `syscall(...)`，杜绝自拦截死循环。
3. **`fork()` 隔离（`pthread_atfork`）**：
   当 Redis 执行 `BGSAVE` / `BGREWRITEAOF` 或 Nginx Master `fork()` Worker 时，子进程回调立即置位禁用继承的 DPDK 状态，避免父子进程并发争抢同一 DPDK 队列。

---

## 4. 核心数据结构关系

```text
struct us_global (us)
 ├── fds[65536]       ──▶ struct us_socket*（支持 dup 多别名引用计数 refs）
 ├── sockets          ──▶ 活跃连接单链表
 │    └── struct us_socket
 │         ├── rx[1MiB]      : 连续可读环形缓冲区（rx_head, rx_len, rx_limit）
 │         ├── ooo           : 按 seq 升序、互不重叠的乱序接收链表（上限 256 节点）
 │         ├── tx_head..tail : 发送块 FIFO 链表（单块最大 60KiB；小块走 512 槽静态池）
 │         └── event_regs ───┐ 反向订阅链：记录监听当前 socket 的全部 epoll 注册项
 │                           │
 └── epolls           ──▶ struct us_epoll 链表
      └── struct us_epoll    │
           ├── regs          : 全量注册表（仅 epoll_ctl ADD/MOD/DEL 遍历）
           └── ready_head ◄──┘ 侵入式双向 FIFO 就绪队列（epoll_wait O(1) 消费）
```

---

## 5. 关键协议与性能优化设计

### 5.1 TCP 发送滑动窗口与 O(1) 部分确认回收
- 维护三指针不变量：`snd_una <= snd_nxt <= snd_end`；可发送额度 `remaining = min(cwnd, snd_wnd) - (snd_nxt - snd_una)`。
- 发送队列节点（`struct us_segment`）支持最大 `60 KiB` 大块以适配 TSO；收到落在块中间的部分 ACK 时，仅向右递增 `segment->offset` 与 `segment->seq` 并扣减 `segment->len`，实现 **O(1) 零 `memmove` 回收**。
- 采用 `(snd_wl1, snd_wl2)` 校验对端窗口更新报文的新旧次序，防止网络乱序到达的旧窗口通告覆盖最新窗口。

### 5.2 接收乱序重组与延迟 FIN 交付
- 新到达报文依次经过左裁剪（剔除小于 `rcv_nxt` 的重叠旧字节）与右裁剪（限制在接收窗口与乱序 `FIN` 边界内）。
- 按序段（`seq == rcv_nxt`）直接写入 `rx` 环形缓冲并顺序合并后续连续的 `ooo` 片段；乱序段在插入 `ooo` 时自动切分并剔除重叠区间，严格维持链表升序且互不重叠。
- 若带 `FIN` 的尾段早于前置数据到达，协议栈先记录 `pending_fin = true` 与 `fin_seq`，待 `rcv_nxt` 追平 `fin_seq` 时再正式置位 `eof` 并推进四次挥手状态，确保流字节零丢失。

### 5.3 NewReno 拥塞控制与动态 RTO
- **拥塞避免精度保障**：使用字节累加器 `ca_credit` 累计确认字节，满一个 `cwnd` 时增加 `1 * MSS`，避免小报文确认场景下 `mss * mss / cwnd` 整数除法截断导致窗口停滞。
- **NewReno 部分 ACK 恢复**：进入快速恢复时记录边界 `recovery_end = snd_nxt`；收到未越过 `recovery_end` 的部分 ACK 时，按 RFC 6582 同步收缩临时充气的 `cwnd` 并立即标记新队头重传，同一窗口丢多包无需等待 RTO。
- **单连接 RTO 与 Karn 规则**：整条连接共享单个 `rto_started_at` 定时器；仅对未重传过的队头段采样 RTT 更新 `SRTT / RTTVAR` 并计算 `RTO = SRTT + 4 * RTTVAR`；超时重传采用指数退避（封顶 60s），连续失败 11 次中止连接。

### 5.4 热路径零拷贝与内存优化
- **静态对象池**：`tcp_buffer.c` 内置 512 槽 `.bss` 静态小段池（内嵌 1460B 载荷），`udp.c` 内置 1024 槽静态报文池，热路径小包收发实现零堆分配。
- **共享 `mbuf` 零拷贝发送**：在 `packet_gso` / `virtio_user` 后端下，大块发送数据直接分配于 DPDK `mbuf` 中；发包及重传时仅分配约 66B 首部 `mbuf`，通过 `rte_pktmbuf_clone()` 与 `rte_pktmbuf_chain()` 引用原载荷切片，由 DPDK 驱动与 TCP ACK 独立管理引用计数。
- **O(1) 流查表与 64 位校验和**：`tcp.c` 维护 256 槽直接映射四元组流缓存（释放连接时即时失效），`packet.c` 维护单槽 `last_arp_slot` 快路径与 64 位宽字反码校验和 `sum_bytes()`，大幅降低高并发与纯软件校验和路径的 CPU 开销。
