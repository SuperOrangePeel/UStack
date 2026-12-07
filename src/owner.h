#ifndef USTACK_OWNER_H
#define USTACK_OWNER_H

#include <stdbool.h>

/* 一个线程拥有整个协议栈：其他线程只查 fd 分类，不访问连接或注册表。
 * 首次 init/socket/epoll_create 确定所属线程，之后不转移所有权。
 * 原子操作只用于声明所有权和发布 fd 分类，不用互斥锁或自旋锁。 */
enum us_fd_role { US_FD_SOCKET = 1, US_FD_EPOLL = 2, US_FD_WATCHED = 4 };
int us_require_owner(void); // 所属线程返回 0；其他线程返回 -1/EPERM。
bool us_on_owner_thread(void);
bool us_owner_exists(void);
unsigned us_fd_roles(int fd); // 可从任意线程查询，绝不解引用 socket。
int us_fd_require_owner(int fd); // 普通 fd 不限制；本栈管理的 fd 检查线程。
void us_fd_mark(int fd, unsigned role); // 以下修改函数只由所属线程调用。
void us_fd_unmark(int fd, unsigned role);
void us_fd_watch_native(int fd, int delta); // 同一个 native fd 可注册到多个 epoll。

/* 持续轮询时给 CPU 一个提示，不进入调度器、不产生 sched_yield 系统调用。 */
static inline void us_cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}
#endif
