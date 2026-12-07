/* Soft-RoCE 测试共享控制信息。共享文件只交换 QP/MR 参数，不传输测试正文。
 * 数据必须由标准 RC RDMA READ/WRITE 完成；计时从双方 QP 就绪后开始。 */
#ifndef FIVE_ROCE_COMMON_H
#define FIVE_ROCE_COMMON_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { ROCE_BLOCK = 65536, ROCE_MTU = 1024 };
struct roce_meta { unsigned qpn, rkey; unsigned long long address; char gid[33]; };
static inline double roce_now(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec+t.tv_nsec/1e9;
}
static inline void roce_die(const char *s) { perror(s); exit(1); }
static inline unsigned char roce_pattern(size_t n) { return (unsigned char)((n*7+11)%251); }
static inline void roce_meta_write(const char *path, const struct roce_meta *m) {
    char temporary[4096]; snprintf(temporary,sizeof(temporary),"%s.tmp-%ld",path,(long)getpid());
    FILE *f=fopen(temporary,"w"); if (!f) roce_die("metadata open");
    fprintf(f,"{\"qpn\":%u,\"rkey\":%u,\"address\":%llu,\"gid\":\"%s\"}\n",m->qpn,m->rkey,m->address,m->gid);
    if (fclose(f) || rename(temporary,path)) roce_die("metadata publish");
}
static inline void roce_meta_read(const char *path, struct roce_meta *m) {
    double deadline=roce_now()+30;
    FILE *f;
    while (!(f=fopen(path,"r"))) { if (roce_now()>deadline) roce_die("metadata timeout"); usleep(10000); }
    int fields=fscanf(f,"{\"qpn\":%u,\"rkey\":%u,\"address\":%llu,\"gid\":\"%32[^\"]\"}",
        &m->qpn,&m->rkey,&m->address,m->gid);
    fclose(f);
    if (fields!=4 || strlen(m->gid)!=32) { fprintf(stderr,"bad QP metadata\n"); exit(1); }
}
#endif
