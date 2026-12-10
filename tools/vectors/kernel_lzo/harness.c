/*
 * Test-vector generator: reads inputs (u32 count, then u32 length + bytes each) on stdin and
 * writes, for each input, the kernel's lzo1x_1_compress output then its lzorle1x_1_compress
 * output (u32 length + bytes each) on stdout. Built against an unmodified copy of the kernel's
 * lib/lzo/lzo1x_compress.c fetched by build.sh; nothing from it is shipped in this repository.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <linux/lzo.h>

static void read_exact(void *buf, size_t n) {
    if (fread(buf, 1, n, stdin) != n) { fprintf(stderr, "short read\n"); exit(1); }
}

static void emit(const unsigned char *buf, uint32_t n) {
    fwrite(&n, 4, 1, stdout);
    fwrite(buf, 1, n, stdout);
}

int main(void) {
    static unsigned short wrkmem[LZO1X_1_MEM_COMPRESS / sizeof(unsigned short)];
    uint32_t count;
    read_exact(&count, 4);
    for (uint32_t i = 0; i < count; i++) {
        uint32_t len;
        read_exact(&len, 4);
        unsigned char *in = malloc(len + 1);
        read_exact(in, len);
        size_t cap = lzo1x_worst_compress(len) + 16;
        unsigned char *out = malloc(cap);
        size_t out_len = cap;
        if (lzo1x_1_compress(in, len, out, &out_len, wrkmem) != LZO_E_OK) { fprintf(stderr, "lzo fail %u\n", i); return 1; }
        emit(out, (uint32_t)out_len);
        out_len = cap;
        if (lzorle1x_1_compress(in, len, out, &out_len, wrkmem) != LZO_E_OK) { fprintf(stderr, "lzo-rle fail %u\n", i); return 1; }
        emit(out, (uint32_t)out_len);
        free(in);
        free(out);
    }
    return 0;
}
