// 独立的逐字节参考模型，检查跨尾部、整圈、零长度和输出边界。
#include "buffer.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static void check(size_t capacity, size_t offset, size_t len) {
    uint8_t *actual = malloc(capacity + 2), *expected = malloc(capacity + 2);
    uint8_t *input = malloc(capacity + 2), *output = malloc(capacity + 2);
    assert(actual && expected && input && output);
    memset(actual, 0xa5, capacity + 2);
    memset(expected, 0xa5, capacity + 2);
    memset(output, 0x5a, capacity + 2);
    for (size_t i = 0; i < capacity + 2; i++)
        input[i] = (uint8_t)(i * 17 + i / 251);
    for (size_t i = 0; i < len; i++)
        expected[1 + (offset + i) % capacity] = input[i];
    us_ring_write(actual + 1, capacity, offset, input, len);
    assert(memcmp(actual, expected, capacity + 2) == 0);
    us_ring_read(output + 1, actual + 1, capacity, offset, len);
    assert(memcmp(output + 1, input, len) == 0);
    assert(output[0] == 0x5a);
    for (size_t i = len + 1; i < capacity + 2; i++)
        assert(output[i] == 0x5a);
    free(actual); free(expected); free(input); free(output);
}

int main(void) {
    for (size_t cap = 1; cap <= 33; cap++)
        for (size_t offset = 0; offset < cap; offset++)
            for (size_t len = 0; len <= cap; len++)
                check(cap, offset, len);
    const size_t offsets[] = {0, 1, 1460, 32768, 65533, 65534};
    const size_t lengths[] = {0, 1, 2, 64, 1460, 32768, 65534, 65535};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(*offsets); i++)
        for (size_t j = 0; j < sizeof(lengths) / sizeof(*lengths); j++)
            check(65535, offsets[i], lengths[j]);
    us_ring_write(NULL, 1, 0, NULL, 0);
    us_ring_read(NULL, NULL, 1, 0, 0);
    puts("ring copy against reference, wrap/full/empty and canaries: PASS");
}
