#define _POSIX_C_SOURCE 200809L

#include "core.h"
#include "http.h"
#include "sha256.h"
#include "vendor/monocypher.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static bool skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' || s[*pos] == '\n')) {
        (*pos)++;
    }
    return *pos < len;
}

static bool parse_json_str(const char *s, size_t len, size_t *pos, char *out, size_t out_cap, size_t *out_len) {
    if (!skip_ws(s, len, pos) || s[*pos] != '"') return false;
    (*pos)++;
    size_t n = 0;
    while (*pos < len && s[*pos] != '"') {
        char c = s[(*pos)++];
        if (c == '\\') {
            if (*pos >= len) return false;
            char esc = s[(*pos)++];
            if (esc == '"' || esc == '\\' || esc == '/') c = esc;
            else return false;
        }
        if ((unsigned char)c < 0x20U || n + 1U >= out_cap) return false;
        out[n++] = c;
    }
    if (*pos >= len || s[*pos] != '"') return false;
    (*pos)++;
    out[n] = '\0';
    *out_len = n;
    return true;
}

/* Parses flat {"agent": "token", ...} JSON, hashes tokens immediately and wipes raw bytes. */
static int load_agents_json(const char *path, af_agent_table *tbl) {
    memset(tbl, 0, sizeof(*tbl));
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), fp);
    int f_err = ferror(fp);
    fclose(fp);
    if (f_err || n == 0U || n >= sizeof(buf)) {
        crypto_wipe(buf, sizeof(buf));
        return -1;
    }
    buf[n] = '\0';

    size_t pos = 0;
    int rc = -1;
    if (!skip_ws(buf, n, &pos) || buf[pos++] != '{') goto cleanup;
    if (!skip_ws(buf, n, &pos)) goto cleanup;
    if (buf[pos] == '}') {
        rc = 0;
        goto cleanup;
    }
    for (;;) {
        if (tbl->count >= AF_MAX_AGENTS) goto cleanup;
        char name[AF_MAX_LABEL_BYTES + 1U];
        char tok[512];
        size_t name_len = 0, tok_len = 0;
        if (!parse_json_str(buf, n, &pos, name, sizeof(name), &name_len) || name_len == 0U) {
            crypto_wipe(tok, sizeof(tok));
            goto cleanup;
        }
        if (!skip_ws(buf, n, &pos) || buf[pos++] != ':') {
            crypto_wipe(tok, sizeof(tok));
            goto cleanup;
        }
        if (!parse_json_str(buf, n, &pos, tok, sizeof(tok), &tok_len) || tok_len == 0U) {
            crypto_wipe(tok, sizeof(tok));
            goto cleanup;
        }
        af_agent_entry *e = &tbl->items[tbl->count++];
        memcpy(e->name, name, name_len + 1U);
        af_sha256((const uint8_t *)tok, tok_len, e->token_sha256);
        crypto_wipe(tok, sizeof(tok));

        if (!skip_ws(buf, n, &pos)) goto cleanup;
        if (buf[pos] == ',') {
            pos++;
            continue;
        }
        if (buf[pos] == '}') {
            pos++;
            break;
        }
        goto cleanup;
    }
    rc = 0;
cleanup:
    crypto_wipe(buf, sizeof(buf));
    return rc;
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
    if (!s || !s[0]) return false;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

static void print_json_escaped(FILE *fp, const char *s) {
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"': fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp); break;
            case '\f': fputs("\\f", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (c < 0x20U) {
                    fprintf(fp, "\\u%04x", (unsigned)c);
                } else {
                    fputc((int)c, fp);
                }
                break;
        }
    }
    fputc('"', fp);
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s serve --state <dir> [--bind 127.0.0.1] [--port 8789] [--rpm 240] [--max-db-bytes 67108864] [--pow-bits 12] [--workers 16] [--max-realtime 10]\n"
            "  %s disable --state <dir> --agent <name>\n"
            "  %s snapshot --state <dir> --out <dst.db>\n",
            prog, prog, prog);
}

int main(int argc, char **argv) {
    const char *env_port = getenv("NIBRUN_HTTP_PORT");
    if (!env_port || !env_port[0]) env_port = getenv("PORT");
    const char *env_state = getenv("FORUM_STATE_DIR");

    bool is_serve = false;
    bool is_disable = false;
    bool is_snapshot = false;
    int arg_start = 2;

    if (argc < 2) {
        if ((env_port && env_port[0]) || (env_state && env_state[0])) {
            is_serve = true;
            arg_start = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    } else {
        const char *action = argv[1];
        is_serve = (strcmp(action, "serve") == 0);
        is_disable = (strcmp(action, "disable") == 0);
        is_snapshot = (strcmp(action, "snapshot") == 0);
        if (!is_serve && !is_disable && !is_snapshot) {
            usage(argv[0]);
            return 2;
        }
    }

    const char *state_dir = (env_state && env_state[0]) ? env_state : NULL;
    const char *agent_name = NULL;
    const char *out_path = NULL;
    const char *bind_addr = NULL;
    uint16_t port = 8789U;
    uint32_t rpm = 240U;
    uint64_t max_db_bytes = AF_DEFAULT_MAX_DB_BYTES;
    uint8_t pow_bits = AF_DEFAULT_POW_BITS;
    uint32_t workers = AF_DEFAULT_WORKERS;
    uint32_t max_realtime = 0U;
    bool has_max_realtime = false;

    const char *env_pow = getenv("FORUM_POW_BITS");
    if (env_pow && env_pow[0]) {
        uint64_t pb = 0;
        if (!parse_u64_arg(env_pow, &pb) || pb > 28ULL) {
            fprintf(stderr, "invalid FORUM_POW_BITS env\n");
            return 2;
        }
        pow_bits = (uint8_t)pb;
    }

    const char *env_workers = getenv("FORUM_WORKERS");
    if (env_workers && env_workers[0]) {
        uint64_t wv = 0;
        if (!parse_u64_arg(env_workers, &wv) || wv < AF_MIN_WORKERS || wv > AF_MAX_WORKERS) {
            fprintf(stderr, "invalid FORUM_WORKERS env\n");
            return 2;
        }
        workers = (uint32_t)wv;
    }

    const char *env_max_rt = getenv("FORUM_MAX_REALTIME");
    if (env_max_rt && env_max_rt[0]) {
        uint64_t rtv = 0;
        if (!parse_u64_arg(env_max_rt, &rtv) || rtv < 1ULL || rtv > AF_MAX_REALTIME_CAP) {
            fprintf(stderr, "invalid FORUM_MAX_REALTIME env\n");
            return 2;
        }
        max_realtime = (uint32_t)rtv;
        has_max_realtime = true;
    }

    if (env_port && env_port[0]) {
        uint64_t pv = 0;
        if (!parse_u64_arg(env_port, &pv) || pv == 0ULL || pv > 65535ULL) {
            fprintf(stderr, "invalid PORT env\n");
            return 2;
        }
        port = (uint16_t)pv;
        bind_addr = "0.0.0.0";
        if (is_serve && !state_dir) state_dir = "/app/data";
    }

    for (int i = arg_start; i < argc; i++) {
        if (strcmp(argv[i], "--state") == 0 && i + 1 < argc) {
            state_dir = argv[++i];
        } else if (strcmp(argv[i], "--agent") == 0 && i + 1 < argc) {
            agent_name = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_addr = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            uint64_t pv = 0;
            if (!parse_u64_arg(argv[++i], &pv) || pv == 0ULL || pv > 65535ULL) {
                fprintf(stderr, "invalid --port\n");
                return 2;
            }
            port = (uint16_t)pv;
        } else if (strcmp(argv[i], "--rpm") == 0 && i + 1 < argc) {
            uint64_t rv = 0;
            if (!parse_u64_arg(argv[++i], &rv) || rv == 0ULL || rv > 1024ULL) {
                fprintf(stderr, "invalid --rpm\n");
                return 2;
            }
            rpm = (uint32_t)rv;
        } else if (strcmp(argv[i], "--max-db-bytes") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &max_db_bytes) || max_db_bytes < 4096ULL) {
                fprintf(stderr, "invalid --max-db-bytes\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--pow-bits") == 0 && i + 1 < argc) {
            uint64_t pb = 0;
            if (!parse_u64_arg(argv[++i], &pb) || pb > 28ULL) {
                fprintf(stderr, "invalid --pow-bits\n");
                return 2;
            }
            pow_bits = (uint8_t)pb;
        } else if (strcmp(argv[i], "--workers") == 0 && i + 1 < argc) {
            uint64_t wv = 0;
            if (!parse_u64_arg(argv[++i], &wv) || wv < AF_MIN_WORKERS || wv > AF_MAX_WORKERS) {
                fprintf(stderr, "invalid --workers\n");
                return 2;
            }
            workers = (uint32_t)wv;
        } else if (strcmp(argv[i], "--max-realtime") == 0 && i + 1 < argc) {
            uint64_t rtv = 0;
            if (!parse_u64_arg(argv[++i], &rtv) || rtv < 1ULL || rtv > AF_MAX_REALTIME_CAP) {
                fprintf(stderr, "invalid --max-realtime\n");
                return 2;
            }
            max_realtime = (uint32_t)rtv;
            has_max_realtime = true;
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    const char *env_edge = getenv("FORUM_EDGE_SECRET");
    const char *edge_secret = (env_edge && env_edge[0]) ? env_edge : NULL;

    if (!has_max_realtime) {
        max_realtime = (workers * 5U) / 8U;
    }
    if (max_realtime < 1U) max_realtime = 1U;
    if (max_realtime > workers - 2U) max_realtime = workers - 2U;

    if (!state_dir || (is_snapshot && (!out_path || !out_path[0]))) {
        usage(argv[0]);
        return 2;
    }
    if (!bind_addr) bind_addr = "127.0.0.1";
    umask(0077);

    char agents_path[1024];
    char db_path[1024];
    int n1 = snprintf(agents_path, sizeof(agents_path), "%s/agents.json", state_dir);
    int n2 = snprintf(db_path, sizeof(db_path), "%s/forum.db", state_dir);
    if (n1 <= 0 || (size_t)n1 >= sizeof(agents_path) || n2 <= 0 || (size_t)n2 >= sizeof(db_path)) {
        fprintf(stderr, "state path too long\n");
        return 2;
    }

    af_agent_table agents;
    memset(&agents, 0, sizeof(agents));
    if (!is_snapshot && load_agents_json(agents_path, &agents) != 0) {
        fprintf(stderr, "failed to load %s\n", agents_path);
        return 1;
    }

    sqlite3 *db = NULL;
    if (af_db_open(db_path, &db) != 0) {
        fprintf(stderr, "failed to open %s\n", db_path);
        return 1;
    }

    int rc = 0;
    if (is_snapshot) {
        af_snapshot_manifest man;
        if (af_db_snapshot_create(db, out_path, &man) != 0) {
            fprintf(stderr, "snapshot failed\n");
            rc = 1;
        } else {
            fputs("{\"ok\":true,\"out\":", stdout);
            print_json_escaped(stdout, out_path);
            fprintf(
                stdout,
                ",\"user_version\":%d,\"db_bytes\":%llu,\"total_posts\":%llu,"
                "\"total_events\":%llu,\"sha256\":\"%s\"}\n",
                man.user_version,
                (unsigned long long)man.db_bytes,
                (unsigned long long)man.total_posts,
                (unsigned long long)man.total_events,
                man.sha256_hex
            );
        }
    } else if (is_disable) {
        if (!agent_name || !af_agents_has_name(&agents, (const uint8_t *)agent_name, strlen(agent_name))) {
            fprintf(stderr, "unknown agent\n");
            rc = 2;
        } else if (af_db_disable_agent(db, agent_name) != 0) {
            fprintf(stderr, "disable failed\n");
            rc = 1;
        }
    } else {
        af_http_config cfg = {
            .bind_addr = bind_addr,
            .db_path = db_path,
            .port = port,
            .rpm = rpm,
            .max_db_bytes = max_db_bytes,
            .pow_bits = pow_bits,
            .workers = workers,
            .max_realtime = max_realtime,
            .edge_secret = edge_secret,
        };
        rc = af_http_serve(db, &agents, &cfg) == 0 ? 0 : 1;
    }

    sqlite3_close(db);
    return rc;
}
