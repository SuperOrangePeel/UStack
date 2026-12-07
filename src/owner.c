/*
 * ============================================================================
 * UStack - 第 1 层：单线程归属控制与无锁 fd 角色表
 * ----------------------------------------------------------------------------
 * 上游调用方：
 *   • preload.c / runtime.c / readiness.c
 *
 * 设计说明（单线程无锁隔离）：
 *   协议栈采用单线程独占（Single-Owner）无锁架构。对于多线程应用（如 Redis 后台
 *   bio 写盘线程），非网络线程调用 close()/write() 同样会经过 LD_PRELOAD 拦截层。
 *
 *   解法（零锁、绝对安全）：
 *     1. 维护一个 64KB 的无锁原子字节数组 fd_roles[65536]，每个 fd 只有 3 个位标记：
 *          US_FD_SOCKET(托管 socket) / US_FD_EPOLL(托管 epoll) / US_FD_WATCHED(被托管 epoll 监听的原生 fd)
 *     2. 后台线程调 close(普通文件 fd) 时，只原子读一眼 fd_roles[fd] == 0，立刻直走原生 syscall，
 *        完全不解引用任何协议栈指针！
 *     3. 如果后台线程真的误操作了托管 socket，us_require_owner() 立刻拦截返回 EPERM。
 * ============================================================================
 */

#include "internal.h"

static bool owner_claimed;                // 进程是否已经认领了唯一的协议栈所属线程（原子发布）
static _Thread_local bool current_owner;  // 线程局部快速缓存：本线程是不是所属线程？
static unsigned char fd_roles[US_MAX_FD]; // 无锁原子角色表，供所有线程安全查询每个 fd 归谁管
static unsigned native_watch_count[US_MAX_FD]; // 一个原生 fd 同时被几个混合 epoll 监听（仅所属线程改）
_Static_assert(__atomic_always_lock_free(1, 0), "fd role publication must be lock-free");

/* 快速判断当前线程是不是协议栈的唯一所属线程（且不是 fork 出来的子进程） */
bool us_on_owner_thread(void) { return current_owner && !us.forked; }

/* 原子查询进程里是否已经有线程认领了协议栈所有权 */
bool us_owner_exists(void) { return __atomic_load_n(&owner_claimed, __ATOMIC_ACQUIRE); }

/*
 * 校验“当前线程是否是协议栈的唯一主人”：
 *   - 第一次调用的线程通过原子 CAS 认领所有权（把 current_owner 置 true）；
 *   - 以后主人线程进来直接命中 _Thread_local 快速路径，零原子开销；
 *   - 其他后台线程误闯进来直接返回 EPERM，保护单线程数据结构不被并发破坏。
 */
int us_require_owner(void) {
    if (us.forked) {
        errno = ENOTSUP;
        return -1;
    }
    if (current_owner)
        return 0;
    bool expected = false;
    if (__atomic_compare_exchange_n(&owner_claimed, &expected, true, false, __ATOMIC_ACQ_REL,
                                    __ATOMIC_ACQUIRE)) {
        current_owner = true;
        return 0;
    }
    errno = EPERM;
    return -1;
}

/* 无锁原子读取 fd 的角色位图（任何线程都可安全调用，返回 0 说明是普通 Linux 原生 fd） */
unsigned us_fd_roles(int fd) {
    return (fd >= 0 && fd < US_MAX_FD) ? __atomic_load_n(&fd_roles[fd], __ATOMIC_ACQUIRE) : 0;
}

/* 如果 fd 属于协议栈管理（任意角色位非 0），就强制校验当前线程必须是主人 */
int us_fd_require_owner(int fd) { return (!us_internal && us_fd_roles(fd)) ? us_require_owner() : 0; }

/* 给 fd 打上角色标记（仅唯一所属线程写，无需带锁 RMW，RELAXED 读 + RELEASE 写即安全） */
void us_fd_mark(int fd, unsigned role) {
    if (fd >= 0 && fd < US_MAX_FD) {
        unsigned char value = __atomic_load_n(&fd_roles[fd], __ATOMIC_RELAXED);
        __atomic_store_n(&fd_roles[fd], (unsigned char)(value | role), __ATOMIC_RELEASE);
    }
}

/* 清除 fd 的指定角色标记（在 close / 销毁 epoll / 取消监听原生 fd 时调用） */
void us_fd_unmark(int fd, unsigned role) {
    if (fd >= 0 && fd < US_MAX_FD) {
        unsigned char value = __atomic_load_n(&fd_roles[fd], __ATOMIC_RELAXED);
        __atomic_store_n(&fd_roles[fd], (unsigned char)(value & ~role), __ATOMIC_RELEASE);
    }
}

/* 维护原生 fd 被多少个托管 epoll 监听的引用计数（归零后才摘掉 US_FD_WATCHED 标记） */
void us_fd_watch_native(int fd, int delta) {
    if (delta > 0) {
        if (native_watch_count[fd]++ == 0)
            us_fd_mark(fd, US_FD_WATCHED);
    } else if (native_watch_count[fd] && --native_watch_count[fd] == 0) {
        us_fd_unmark(fd, US_FD_WATCHED);
    }
}
