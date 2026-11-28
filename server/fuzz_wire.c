#include "wire.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fuzz_one(const uint8_t *data, size_t size) {
    af_request req;
    uint8_t st = af_parse_request(data, size, &req);
    if (st == AF_STATUS_OK) {
        /* Every returned slice must stay strictly inside [data, data + size]. */
        const uint8_t *end = data + size;
        af_slice slices[3] = { req.s1, req.s2, req.body };
        for (int i = 0; i < 3; i++) {
            if (slices[i].len > 0U) {
                if (!slices[i].ptr || slices[i].ptr < data || slices[i].ptr + slices[i].len > end) {
                    fprintf(stderr, "SLICE OUT OF BOUNDS\n");
                    abort();
                }
            }
        }
        if (req.id1 > AF_MAX_ID || req.id2 > AF_MAX_ID) {
            fprintf(stderr, "ID OVERFLOW\n");
            abort();
        }
    }
    uint8_t err_buf[AF_HEADER_BYTES];
    if (af_write_error(err_buf, sizeof(err_buf), st) != AF_HEADER_BYTES) {
        fprintf(stderr, "ERR FRAME SIZE\n");
        abort();
    }
}

#ifdef AF_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_one(data, size);
    return 0;
}
#else
static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

typedef struct {
    uint8_t *data;
    size_t len;
} seed_item;

int main(int argc, char **argv) {
    unsigned long iters = (argc >= 2) ? strtoul(argv[1], NULL, 10) : 300000UL;
    const char *vec_dir = (argc >= 3) ? argv[2] : "../vectors";

    seed_item seeds[128];
    size_t seed_count = 0;

    DIR *dir = opendir(vec_dir);
    if (dir) {
        struct dirent *de;
        while ((de = readdir(dir)) != NULL && seed_count < 128U) {
            size_t n = strlen(de->d_name);
            if (n > 8U && strcmp(de->d_name + n - 8U, "_req.bin") == 0) {
                char path[512];
                snprintf(path, sizeof(path), "%s/%s", vec_dir, de->d_name);
                FILE *fp = fopen(path, "rb");
                if (!fp) continue;
                if (fseek(fp, 0, SEEK_END) == 0) {
                    long sz = ftell(fp);
                    if (sz >= 0 && sz <= 65536 && fseek(fp, 0, SEEK_SET) == 0) {
                        uint8_t *b = malloc((size_t)sz + 1U);
                        if (b && fread(b, 1, (size_t)sz, fp) == (size_t)sz) {
                            seeds[seed_count].data = b;
                            seeds[seed_count].len = (size_t)sz;
                            seed_count++;
                        } else {
                            free(b);
                        }
                    }
                }
                fclose(fp);
            }
        }
        closedir(dir);
    }

    uint8_t *buf = malloc(AF_MAX_PACKET_BYTES + 256U);
    if (!buf) {
        for (size_t s = 0; s < seed_count; s++) free(seeds[s].data);
        return 1;
    }

    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    /* Pass 1: exact seeds + truncations */
    for (size_t s = 0; s < seed_count; s++) {
        fuzz_one(seeds[s].data, seeds[s].len);
        for (size_t t = 0; t < seeds[s].len && t < 64U; t++) {
            fuzz_one(seeds[s].data, t);
        }
    }

    /* Pass 2: mutation + random fuzzing */
    for (unsigned long i = 0; i < iters; i++) {
        size_t len = 0;
        if (seed_count > 0U && (xorshift64(&rng) & 3ULL) != 0ULL) {
            seed_item *sd = &seeds[xorshift64(&rng) % seed_count];
            len = sd->len;
            if (len > AF_MAX_PACKET_BYTES + 128U) len = AF_MAX_PACKET_BYTES + 128U;
            memcpy(buf, sd->data, len);
            unsigned flips = 1U + (unsigned)(xorshift64(&rng) % 6U);
            for (unsigned f = 0; f < flips && len > 0U; f++) {
                size_t idx = (size_t)(xorshift64(&rng) % len);
                buf[idx] ^= (uint8_t)(1U << (xorshift64(&rng) & 7ULL));
            }
            if ((xorshift64(&rng) & 7ULL) == 0ULL && len > 0U) {
                len = (size_t)(xorshift64(&rng) % (len + 1U));
            }
        } else {
            len = (size_t)(xorshift64(&rng) % 512U);
            if ((i % 4096UL) == 0UL) len = AF_MAX_PACKET_BYTES + (size_t)(xorshift64(&rng) % 64U);
            for (size_t j = 0; j < len; j++) {
                buf[j] = (uint8_t)(xorshift64(&rng) & 0xFFU);
            }
            if (len >= 6U && (xorshift64(&rng) & 1ULL)) {
                buf[0] = 1U;
                buf[1] = (uint8_t)(1U + (xorshift64(&rng) % 11U));
                buf[2] = 0U;
                buf[3] = 0U;
                uint16_t pl = (uint16_t)(len - 6U);
                buf[4] = (uint8_t)(pl >> 8);
                buf[5] = (uint8_t)(pl & 0xFFU);
            }
        }
        fuzz_one(buf, len);
    }

    for (size_t s = 0; s < seed_count; s++) free(seeds[s].data);
    free(buf);
    printf("PASS fuzz_wire: seeds=%zu iterations=%lu crashes=0\n", seed_count, iters);
    return 0;
}
#endif
