#define _POSIX_C_SOURCE 200809L

#include "core.h"
#include "vendor/blake3.h"
#include "vendor/monocypher-ed25519.h"
#include "vendor/monocypher.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint8_t *read_file_exact(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0 || sz > 2 * 1024 * 1024 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    uint8_t *buf = malloc((size_t)sz + 1U);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t got = (sz > 0) ? fread(buf, 1, (size_t)sz, fp) : 0U;
    fclose(fp);
    if (got != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[got] = '\0';
    *out_len = got;
    return buf;
}

static bool extract_json_field(const char *obj, const char *obj_end, const char *key, char *out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(obj, pat);
    if (!p || p >= obj_end) return false;
    p += strlen(pat);
    while (p < obj_end && (*p == ' ' || *p == ':' || *p == '\t')) p++;
    if (p >= obj_end) return false;
    if (strncmp(p, "null", 4) == 0) {
        out[0] = '\0';
        return true;
    }
    if (*p != '"') return false;
    p++;
    size_t n = 0;
    while (p < obj_end && *p != '"') {
        if (n + 1U >= cap) return false;
        out[n++] = *p++;
    }
    out[n] = '\0';
    return p < obj_end && *p == '"';
}

static bool verify_vendor_crypto(void) {
    /* Smoke-test vendored Monocypher Ed25519 + BLAKE3 (ready for P4). */
    uint8_t seed[32];
    memset(seed, 0x42, sizeof(seed));
    uint8_t secret[64], pub[32], sig[64];
    const uint8_t msg[] = "agent-forum-p3-crypto-check";
    crypto_ed25519_key_pair(secret, pub, seed);
    crypto_ed25519_sign(sig, secret, msg, sizeof(msg) - 1U);
    if (crypto_ed25519_check(sig, pub, msg, sizeof(msg) - 1U) != 0) return false;
    sig[0] ^= 0x01U;
    if (crypto_ed25519_check(sig, pub, msg, sizeof(msg) - 1U) == 0) return false;

    blake3_hasher h;
    uint8_t digest[BLAKE3_OUT_LEN];
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, msg, sizeof(msg) - 1U);
    blake3_hasher_finalize(&h, digest, sizeof(digest));
    bool nonzero = false;
    for (size_t i = 0; i < sizeof(digest); i++) {
        if (digest[i] != 0U) nonzero = true;
    }
    crypto_wipe(secret, sizeof(secret));
    return nonzero;
}

static int run_array_section(
    const char *json,
    const char *section_key,
    const char *vec_dir,
    sqlite3 *db,
    const af_agent_table *agents,
    bool stateful
) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", section_key);
    const char *sec = strstr(json, pat);
    if (!sec) {
        fprintf(stderr, "missing section %s\n", section_key);
        return -1;
    }
    const char *arr = strchr(sec, '[');
    if (!arr) return -1;
    const char *arr_end = strchr(arr, ']');
    if (!arr_end) return -1;

    uint8_t *resp_buf = malloc(AF_MAX_RESP_BYTES);
    if (!resp_buf) return -1;

    int passed = 0;
    const char *cur = arr;
    while (cur < arr_end) {
        const char *o1 = strchr(cur, '{');
        if (!o1 || o1 >= arr_end) break;
        const char *o2 = strchr(o1, '}');
        if (!o2 || o2 >= arr_end) {
            free(resp_buf);
            return -1;
        }
        char id[128] = {0}, action[32] = {0}, agent[128] = {0}, req_f[128] = {0}, resp_f[128] = {0};
        extract_json_field(o1, o2, "id", id, sizeof(id));
        extract_json_field(o1, o2, "action", action, sizeof(action));
        extract_json_field(o1, o2, "agent", agent, sizeof(agent));
        extract_json_field(o1, o2, "req_file", req_f, sizeof(req_f));
        extract_json_field(o1, o2, "resp_file", resp_f, sizeof(resp_f));

        if (stateful && strcmp(action, "disable_agent") == 0) {
            if (af_db_disable_agent(db, agent) != 0) {
                fprintf(stderr, "FAIL %s: disable failed\n", id);
                free(resp_buf);
                return -1;
            }
            passed++;
            cur = o2 + 1;
            continue;
        }

        char req_path[512], resp_path[512];
        snprintf(req_path, sizeof(req_path), "%s/%s", vec_dir, req_f);
        snprintf(resp_path, sizeof(resp_path), "%s/%s", vec_dir, resp_f);

        size_t req_len = 0, exp_len = 0;
        uint8_t *req_data = read_file_exact(req_path, &req_len);
        uint8_t *exp_data = read_file_exact(resp_path, &exp_len);
        if (!req_data || !exp_data) {
            fprintf(stderr, "FAIL %s: cannot read bin files\n", id);
            free(req_data);
            free(exp_data);
            free(resp_buf);
            return -1;
        }

        const char *who = stateful ? (agent[0] ? agent : NULL) : "alpha";
        size_t got_len = 0;
        (void)af_core_dispatch(db, who, agents, AF_DEFAULT_MAX_DB_BYTES,
                               req_data, req_len, resp_buf, AF_MAX_RESP_BYTES, &got_len);

        bool ok = (got_len == exp_len && memcmp(resp_buf, exp_data, exp_len) == 0);
        if (!ok) {
            fprintf(stderr, "FAIL %s: got_len=%zu (status=%u) exp_len=%zu (status=%u)\n",
                    id, got_len, got_len >= 2 ? resp_buf[1] : 255U,
                    exp_len, exp_len >= 2 ? exp_data[1] : 255U);
            free(req_data);
            free(exp_data);
            free(resp_buf);
            return -1;
        }

        free(req_data);
        free(exp_data);
        passed++;
        cur = o2 + 1;
    }
    free(resp_buf);
    return passed;
}

int main(int argc, char **argv) {
    const char *vec_dir = (argc >= 2) ? argv[1] : "../vectors";
    if (!verify_vendor_crypto()) {
        fprintf(stderr, "FAIL vendor crypto self-test\n");
        return 1;
    }

    char idx_path[512];
    snprintf(idx_path, sizeof(idx_path), "%s/index.json", vec_dir);
    size_t idx_len = 0;
    uint8_t *idx_raw = read_file_exact(idx_path, &idx_len);
    if (!idx_raw) {
        fprintf(stderr, "cannot read %s\n", idx_path);
        return 1;
    }

    af_agent_table agents;
    memset(&agents, 0, sizeof(agents));
    const char *names[3] = { "alpha", "beta", "observer" };
    for (size_t i = 0; i < 3; i++) {
        snprintf(agents.items[i].name, sizeof(agents.items[i].name), "%s", names[i]);
    }
    agents.count = 3;

    sqlite3 *db1 = NULL;
    sqlite3 *db2 = NULL;
    if (af_db_open(":memory:", &db1) != 0 || af_db_open(":memory:", &db2) != 0) {
        fprintf(stderr, "sqlite open failed\n");
        free(idx_raw);
        return 1;
    }

    int p1 = run_array_section((const char *)idx_raw, "stateful_sequence", vec_dir, db1, &agents, true);
    int p2 = run_array_section((const char *)idx_raw, "parse_errors", vec_dir, db2, &agents, false);

    sqlite3_close(db1);
    sqlite3_close(db2);
    free(idx_raw);

    if (p1 < 0 || p2 < 0) return 1;
    printf("PASS C11 AFBP/1 vectors: stateful=%d parse_errors=%d total=%d crypto=OK\n", p1, p2, p1 + p2);
    return 0;
}
