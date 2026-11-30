#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* 受控 fixture：长度字段驱动 memcpy，写越界；sink 防止 -O1 把拷贝判死码。 */
static volatile uint32_t g_sink;

static void parse_record(const uint8_t *data, size_t size) {
    if (size < 8) return;
    uint16_t len = (uint16_t)(data[4] | (data[5] << 8));
    uint8_t type = data[6];
    if (type != 1) return;
    uint8_t *buf = (uint8_t *)malloc(16);
    if (!buf) return;
    memcpy(buf, data + 8, len);   /* vulnerable when len > 16 */
    uint32_t sum = 0;
    for (int i = 0; i < 16; i++) sum += buf[i];
    g_sink = sum;
    free(buf);
}

static void parse_meta(const uint8_t *data, size_t size) {
    if (size < 4) return;
    char out[8];
    memcpy(out, data, 4);
    out[4] = 0;
    g_sink += (uint32_t)(unsigned char)out[0];
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    uint8_t buf[4096];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n < 4 || memcmp(buf, "FUZZ", 4) != 0) return 1;
    parse_meta(buf, n);
    parse_record(buf, n);
    if (g_sink == 0xdeadbeefu) fprintf(stderr, "sink=%u\n", g_sink);
    return 0;
}
