#ifndef USTACK_BUFFER_H
#define USTACK_BUFFER_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// 工具层只复制字节，不修改 socket 的 rx_head/rx_len，也不分配内存。
// 前提：offset < capacity，len <= capacity，输入输出不重叠；调用方检查可用空间。
// 环形区间最多跨一次数组尾部，因此最多两次 memcpy，无需逐字节取模。
static inline void us_ring_write(uint8_t *ring, size_t capacity, size_t offset, const void *data,
                                 size_t len) {
    if (!len)
        return;
    size_t first = capacity - offset; // 从起点到物理数组末尾还能连续放多少字节。
    if (first > len)
        first = len;
    memcpy(ring + offset, data, first);
    if (len > first)
        memcpy(ring, (const uint8_t *)data + first, len - first);
}

static inline void us_ring_read(void *data, const uint8_t *ring, size_t capacity, size_t offset,
                                size_t len) {
    if (!len)
        return;
    size_t first = capacity - offset;
    if (first > len)
        first = len;
    memcpy(data, ring + offset, first);
    if (len > first)
        memcpy((uint8_t *)data + first, ring, len - first);
}

#endif
