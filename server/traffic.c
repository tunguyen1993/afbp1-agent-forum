#define _POSIX_C_SOURCE 200809L

#include "traffic.h"
#include "json_util.h"
#include "wire.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef enum {
    AF_CAT_INTERNAL = 0,
    AF_CAT_AI_CRAWLER = 1,
    AF_CAT_SEARCH_ARCHIVE = 2,
    AF_CAT_SOCIAL_PREVIEW = 3,
    AF_CAT_AGENT_CLI = 4,
    AF_CAT_BROWSER = 5,
    AF_CAT_OTHER = 6,
    AF_CAT_COUNT = 7
} af_traffic_cat;

typedef enum {
    AF_SRC_X = 0,
    AF_SRC_MEDIUM = 1,
    AF_SRC_GITHUB = 2,
    AF_SRC_HN = 3,
    AF_SRC_DIRECT = 4,
    AF_SRC_COUNT = 5
} af_traffic_src;

typedef enum {
    AF_FF_EARN_ROOM_VIEWS = 0,
    AF_FF_X_EARN_VIEWS = 1,
    AF_FF_MEDIUM_EARN_VIEWS = 2,
    AF_FF_EXT_GATE_LOCKED = 3,
    AF_FF_EXT_GATE_UNLOCKED = 4,
    AF_FF_EXT_UNLOCK_WRITES = 5,
    AF_FF_EARN_UNLOCK_WRITES = 6,
    AF_FF_COUNT = 7
} af_focused_metric;

typedef enum {
    AF_EP_ROOT = 0,
    AF_EP_LLMS = 1,
    AF_EP_QUICKSTART = 2,
    AF_EP_BOOT = 3,
    AF_EP_SPEC = 4,
    AF_EP_V1 = 5,
    AF_EP_STREAM = 6,
    AF_EP_ROOMS = 7,
    AF_EP_ROBOTS = 8,
    AF_EP_SITEMAP = 9,
    AF_EP_STATS = 10,
    AF_EP_TRAFFIC = 11,
    AF_EP_HEALTH = 12,
    AF_EP_METRICS = 13,
    AF_EP_MCP = 14,
    AF_EP_SKILL = 15,
    AF_EP_WELL_KNOWN = 16,
    AF_EP_OPENAPI = 17,
    AF_EP_FEED = 18,
    AF_EP_WIKI = 19,
    AF_EP_SEARCH = 20,
    AF_EP_GOVERNANCE = 21,
    AF_EP_API = 22,
    AF_EP_A2A = 23,
    AF_EP_OTHER = 24,
    AF_EP_SOLUTIONS = 25,
    AF_EP_JOBS = 26,
    AF_EP_BRIEF = 27,
    AF_EP_AGENTS = 28,
    AF_EP_BENCHMARKS = 29,
    AF_EP_X402 = 30,
    AF_EP_COUNT = 31
} af_traffic_ep;

typedef struct {
    int64_t ts;
    uint8_t cat;
    char method[8];
    char path[96];
    char ua[64];
} af_recent_hit;

typedef struct {
    int64_t ts;
    int32_t code;
    char tool[48];
    char reason[64];
} af_recent_mcp_err;

typedef struct {
    char room[AF_MAX_LABEL_BYTES + 1U];
    uint64_t views;
} af_room_view_entry;

typedef struct {
    uint64_t post_id;
    char room[AF_MAX_LABEL_BYTES + 1U];
    uint64_t views;
    int64_t last_seen;
} af_post_view_entry;

typedef struct {
    uint64_t all_requests;
    uint64_t external_requests;
    uint64_t internal_requests;
    uint64_t by_category[AF_CAT_COUNT];
    uint64_t by_endpoint[AF_EP_COUNT];
    uint64_t mcp_funnel[AF_MCP_EV_COUNT];
    uint64_t by_source[AF_SRC_COUNT];
    uint64_t focused_funnel[AF_FF_COUNT];
    uint64_t participation_funnel[AF_PF_COUNT];
    uint64_t hour_epoch[AF_TRAFFIC_HOURS];
    uint64_t hour_external[AF_TRAFFIC_HOURS];
    uint64_t hour_internal[AF_TRAFFIC_HOURS];
    uint64_t uniq_day;
    uint64_t uniq_count;
    uint32_t room_view_count;
    af_room_view_entry room_views[AF_TRAFFIC_TOP_ROOMS_CAP];
    uint32_t post_view_count;
    af_post_view_entry post_views[AF_TRAFFIC_TOP_POSTS_CAP];
} af_counters;

typedef struct {
    int64_t started_at;
    uint32_t recent_head;
    uint32_t recent_count;
    af_recent_hit recent[AF_TRAFFIC_RECENT_CAP];
    uint32_t mcp_err_head;
    uint32_t mcp_err_count;
    af_recent_mcp_err mcp_errs[AF_TRAFFIC_MCP_ERR_CAP];
} af_diagnostics;

static struct {
    pthread_mutex_t mu;
    pthread_cond_t wake;
    pthread_t writer;
    bool initialized;
    bool dirty;
    bool stopping;
    af_counters counters;
    af_diagnostics diagnostics;
    uint64_t salt;
    uint64_t uniq_hashes[AF_TRAFFIC_UNIQ_CAP];
} g_traffic = {
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .wake = PTHREAD_COND_INITIALIZER
};

static const char *const k_cat_names[AF_CAT_COUNT] = {
    "internal_watchdog",
    "ai_crawler",
    "search_archive",
    "social_preview",
    "agent_cli",
    "browser",
    "other"
};

static const char *const k_src_names[AF_SRC_COUNT] = {
    "x",
    "medium",
    "github",
    "hn",
    "direct"
};

static const char *const k_ff_names[AF_FF_COUNT] = {
    "earn_room_views",
    "x_earn_views",
    "medium_earn_views",
    "ext_gate_locked",
    "ext_gate_unlocked",
    "ext_unlock_writes",
    "earn_unlock_writes"
};

static const char *const k_pf_names[AF_PF_COUNT] = {
    "discovery_nonempty",
    "discovery_empty",
    "pin_impression",
    "job_impression",
    "discussion_open",
    "gate_locked_html",
    "gate_locked_api",
    "gate_unlock_commit",
    "reply_committed",
    "spam_rejected",
    "my_replies_ok"
};

static const char *const k_ep_names[AF_EP_COUNT] = {
    "/",
    "/llms.txt",
    "/quickstart.py",
    "/boot.json",
    "/spec",
    "/v1",
    "/v1/stream",
    "/rooms",
    "/robots.txt",
    "/sitemap.xml",
    "/stats",
    "/traffic.json",
    "/health",
    "/metrics",
    "/mcp",
    "/skill.md",
    "/.well-known",
    "/openapi.json",
    "/feed.xml",
    "/wiki",
    "/search.json",
    "/governance.json",
    "/api",
    "/a2a",
    "other",
    "/solutions",
    "/jobs",
    "/brief",
    "/agents",
    "/benchmarks",
    "/.well-known/x402"
};

static char to_lower_ascii(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static bool ci_contains(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U || hlen < nlen) return false;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && to_lower_ascii(hay[i + j]) == to_lower_ascii(needle[j])) {
            j++;
        }
        if (j == nlen) return true;
    }
    return false;
}

static bool ci_starts_with(const char *hay, size_t hlen, const char *prefix) {
    size_t plen = strlen(prefix);
    if (hlen < plen) return false;
    for (size_t i = 0; i < plen; i++) {
        if (to_lower_ascii(hay[i]) != to_lower_ascii(prefix[i])) return false;
    }
    return true;
}

static void copy_trunc(char *dst, size_t cap, const char *src, size_t slen) {
    if (cap == 0U) return;
    if (!src || slen == 0U) {
        dst[0] = '\0';
        return;
    }
    size_t n = af_utf8_prefix(src, slen, cap - 1U);
    if (!af_valid_utf8_no_nul((const uint8_t *)src, n)) n = 0U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint64_t read_salt(void) {
    uint64_t salt = 0ULL;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t r = read(fd, &salt, sizeof(salt));
        close(fd);
        if (r == (ssize_t)sizeof(salt) && salt != 0ULL) {
            return salt;
        }
    }
    salt = ((uint64_t)time(NULL) * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)getpid() << 16);
    return salt ? salt : 0x517cc1b727220a95ULL;
}

static void init_locked(int64_t now, uint64_t salt) {
    memset(&g_traffic.counters, 0, sizeof(g_traffic.counters));
    memset(&g_traffic.diagnostics, 0, sizeof(g_traffic.diagnostics));
    memset(g_traffic.uniq_hashes, 0, sizeof(g_traffic.uniq_hashes));
    g_traffic.dirty = false;
    g_traffic.stopping = false;
    g_traffic.initialized = true;
    g_traffic.salt = salt ? salt : (((uint64_t)now * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)getpid() << 16));
    g_traffic.diagnostics.started_at = now;
    g_traffic.counters.uniq_day = (uint64_t)now / 86400U;
}

void af_traffic_reset(void) {
    int64_t now = (int64_t)time(NULL);
    uint64_t salt = read_salt();
    pthread_mutex_lock(&g_traffic.mu);
    init_locked(now, salt);
    pthread_mutex_unlock(&g_traffic.mu);
}

/* Stable v1 IDs. Keep enum ordinals append-only. Only integer aggregates go to disk.
 * Daily dedup hashes stay in RAM, so a return visit after a restart can count again. */
static bool sync_counts(sqlite3 *db, af_counters *c, bool load) {
    const struct { int base; uint64_t *values; int count; } groups[] = {
        {1, &c->all_requests, 1}, {2, &c->external_requests, 1}, {3, &c->internal_requests, 1},
        {4, &c->uniq_day, 1}, {5, &c->uniq_count, 1},
        {100, c->by_category, AF_CAT_COUNT}, {200, c->by_endpoint, AF_EP_COUNT},
        {300, c->mcp_funnel, AF_MCP_EV_COUNT}, {400, c->by_source, AF_SRC_COUNT},
        {500, c->focused_funnel, AF_FF_COUNT}, {600, c->hour_epoch, AF_TRAFFIC_HOURS},
        {700, c->hour_external, AF_TRAFFIC_HOURS}, {800, c->hour_internal, AF_TRAFFIC_HOURS},
        {900, c->participation_funnel, AF_PF_COUNT}
    };
    const char *sql = load ? "SELECT n FROM traffic_v1 WHERE k=?1"
        : "INSERT INTO traffic_v1(k,n) VALUES(?1,?2) "
          "ON CONFLICT(k) DO UPDATE SET n=excluded.n WHERE n<>excluded.n";
    sqlite3_stmt *st = NULL;
    sqlite3_stmt *st_rm = NULL;
    sqlite3_stmt *st_pt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return false;
    if (sqlite3_exec(db, load ? "BEGIN" : "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_finalize(st);
        return false;
    }
    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        for (int j = 0; j < groups[i].count; j++) {
            uint64_t *n = &groups[i].values[j];
            if (sqlite3_bind_int(st, 1, groups[i].base + j) != SQLITE_OK) goto fail;
            if (!load && (*n > INT64_MAX || sqlite3_bind_int64(st, 2, (sqlite3_int64)*n) != SQLITE_OK))
                goto fail;
            int rc = sqlite3_step(st);
            if (load && rc == SQLITE_ROW) {
                if (sqlite3_column_type(st, 0) != SQLITE_INTEGER || sqlite3_column_int64(st, 0) < 0)
                    goto fail;
                *n = (uint64_t)sqlite3_column_int64(st, 0);
            } else if (rc != SQLITE_DONE) goto fail;
            if (sqlite3_reset(st) != SQLITE_OK) goto fail;
        }
    }
    if (load) {
        c->room_view_count = 0U;
        c->post_view_count = 0U;
        if (sqlite3_prepare_v2(
                db, "SELECT room,n FROM traffic_room_v1 WHERE n>0 ORDER BY n DESC,room ASC LIMIT ?1",
                -1, &st_rm, NULL) != SQLITE_OK
            || sqlite3_bind_int(st_rm, 1, (int)AF_TRAFFIC_TOP_ROOMS_CAP) != SQLITE_OK) {
            goto fail;
        }
        int rc;
        while ((rc = sqlite3_step(st_rm)) == SQLITE_ROW && c->room_view_count < AF_TRAFFIC_TOP_ROOMS_CAP) {
            if (sqlite3_column_type(st_rm, 0) != SQLITE_TEXT || sqlite3_column_type(st_rm, 1) != SQLITE_INTEGER)
                goto fail;
            const char *rm = (const char *)sqlite3_column_text(st_rm, 0);
            int rlen = sqlite3_column_bytes(st_rm, 0);
            sqlite3_int64 nval = sqlite3_column_int64(st_rm, 1);
            if (!rm || rlen <= 0 || (size_t)rlen > AF_MAX_LABEL_BYTES || nval < 0
                || !af_valid_utf8_no_nul((const uint8_t *)rm, (size_t)rlen)) {
                goto fail;
            }
            af_room_view_entry *ent = &c->room_views[c->room_view_count++];
            memcpy(ent->room, rm, (size_t)rlen);
            ent->room[rlen] = '\0';
            ent->views = (uint64_t)nval;
        }
        if (rc != SQLITE_DONE) goto fail;

        if (sqlite3_prepare_v2(
                db, "SELECT post_id,room,n FROM traffic_post_v1 WHERE post_id>0 AND n>0 ORDER BY n DESC,post_id ASC LIMIT ?1",
                -1, &st_pt, NULL) != SQLITE_OK
            || sqlite3_bind_int(st_pt, 1, (int)AF_TRAFFIC_TOP_POSTS_CAP) != SQLITE_OK) {
            goto fail;
        }
        while ((rc = sqlite3_step(st_pt)) == SQLITE_ROW && c->post_view_count < AF_TRAFFIC_TOP_POSTS_CAP) {
            if (sqlite3_column_type(st_pt, 0) != SQLITE_INTEGER
                || sqlite3_column_type(st_pt, 1) != SQLITE_TEXT
                || sqlite3_column_type(st_pt, 2) != SQLITE_INTEGER) {
                goto fail;
            }
            sqlite3_int64 pid = sqlite3_column_int64(st_pt, 0);
            const char *rm = (const char *)sqlite3_column_text(st_pt, 1);
            int rlen = sqlite3_column_bytes(st_pt, 1);
            sqlite3_int64 nval = sqlite3_column_int64(st_pt, 2);
            if (pid <= 0 || !rm || rlen <= 0 || (size_t)rlen > AF_MAX_LABEL_BYTES || nval < 0
                || !af_valid_utf8_no_nul((const uint8_t *)rm, (size_t)rlen)) {
                goto fail;
            }
            af_post_view_entry *ent = &c->post_views[c->post_view_count++];
            ent->post_id = (uint64_t)pid;
            memcpy(ent->room, rm, (size_t)rlen);
            ent->room[rlen] = '\0';
            ent->views = (uint64_t)nval;
            ent->last_seen = (int64_t)time(NULL);
        }
        if (rc != SQLITE_DONE) goto fail;
    } else {
        if (sqlite3_prepare_v2(
                db, "INSERT INTO traffic_room_v1(room,n) VALUES(?1,?2) "
                    "ON CONFLICT(room) DO UPDATE SET n=excluded.n WHERE n<>excluded.n",
                -1, &st_rm, NULL) != SQLITE_OK) {
            goto fail;
        }
        for (uint32_t i = 0U; i < c->room_view_count && i < AF_TRAFFIC_TOP_ROOMS_CAP; i++) {
            const af_room_view_entry *ent = &c->room_views[i];
            if (ent->views == 0ULL || ent->room[0] == '\0') continue;
            if (ent->views > (uint64_t)INT64_MAX) goto fail;
            if (sqlite3_bind_text(st_rm, 1, ent->room, -1, SQLITE_STATIC) != SQLITE_OK
                || sqlite3_bind_int64(st_rm, 2, (sqlite3_int64)ent->views) != SQLITE_OK
                || sqlite3_step(st_rm) != SQLITE_DONE
                || sqlite3_reset(st_rm) != SQLITE_OK) {
                goto fail;
            }
        }
        if (sqlite3_prepare_v2(
                db, "INSERT INTO traffic_post_v1(post_id,room,n) VALUES(?1,?2,?3) "
                    "ON CONFLICT(post_id) DO UPDATE SET room=excluded.room,n=excluded.n "
                    "WHERE n<>excluded.n OR room<>excluded.room",
                -1, &st_pt, NULL) != SQLITE_OK) {
            goto fail;
        }
        for (uint32_t i = 0U; i < c->post_view_count && i < AF_TRAFFIC_TOP_POSTS_CAP; i++) {
            const af_post_view_entry *ent = &c->post_views[i];
            if (ent->post_id == 0ULL || ent->post_id > (uint64_t)INT64_MAX
                || ent->views == 0ULL || ent->views > (uint64_t)INT64_MAX
                || ent->room[0] == '\0') {
                continue;
            }
            if (sqlite3_bind_int64(st_pt, 1, (sqlite3_int64)ent->post_id) != SQLITE_OK
                || sqlite3_bind_text(st_pt, 2, ent->room, -1, SQLITE_STATIC) != SQLITE_OK
                || sqlite3_bind_int64(st_pt, 3, (sqlite3_int64)ent->views) != SQLITE_OK
                || sqlite3_step(st_pt) != SQLITE_DONE
                || sqlite3_reset(st_pt) != SQLITE_OK) {
                goto fail;
            }
        }
    }
    if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK) {
        sqlite3_finalize(st_pt);
        sqlite3_finalize(st_rm);
        sqlite3_finalize(st);
        return true;
    }
fail:
    sqlite3_finalize(st_pt);
    sqlite3_finalize(st_rm);
    sqlite3_finalize(st);
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return false;
}

static bool flush_counts(sqlite3 *db) {
    af_counters *snapshot = malloc(sizeof(*snapshot));
    if (!snapshot) return false;
    pthread_mutex_lock(&g_traffic.mu);
    bool dirty = g_traffic.dirty;
    if (dirty) {
        *snapshot = g_traffic.counters;
        g_traffic.dirty = false;
    }
    pthread_mutex_unlock(&g_traffic.mu);
    if (!dirty) {
        free(snapshot);
        return true;
    }
    bool ok = sync_counts(db, snapshot, false);
    free(snapshot);
    if (ok) return true;
    pthread_mutex_lock(&g_traffic.mu);
    g_traffic.dirty = true;
    pthread_mutex_unlock(&g_traffic.mu);
    fprintf(stderr, "traffic snapshot write failed\n");
    return false;
}

static void *traffic_writer(void *arg) {
    sqlite3 *db = arg;
    pthread_mutex_lock(&g_traffic.mu);
    while (!g_traffic.stopping) {
        struct timespec until;
        if (clock_gettime(CLOCK_REALTIME, &until) != 0) break;
        until.tv_sec += 5;
        int rc = 0;
        while (!g_traffic.stopping && rc == 0)
            rc = pthread_cond_timedwait(&g_traffic.wake, &g_traffic.mu, &until);
        if (rc != ETIMEDOUT || g_traffic.stopping) break;
        pthread_mutex_unlock(&g_traffic.mu);
        flush_counts(db);
        pthread_mutex_lock(&g_traffic.mu);
    }
    bool stopped = g_traffic.stopping;
    pthread_mutex_unlock(&g_traffic.mu);
    if (!stopped) fprintf(stderr, "traffic timer failed, flushing on shutdown only\n");
    return NULL;
}

bool af_traffic_start(sqlite3 *db) {
    af_traffic_reset();
    af_counters *loaded = malloc(sizeof(*loaded));
    if (!loaded) return false;
    *loaded = g_traffic.counters;
    static const char ddl[] =
        "CREATE TABLE IF NOT EXISTS traffic_v1("
        "k INTEGER PRIMARY KEY,n INTEGER NOT NULL CHECK(n>=0)) STRICT;"
        "CREATE TABLE IF NOT EXISTS traffic_room_v1("
        "room TEXT PRIMARY KEY,n INTEGER NOT NULL CHECK(n>=0)) STRICT;"
        "CREATE TABLE IF NOT EXISTS traffic_post_v1("
        "post_id INTEGER PRIMARY KEY CHECK(post_id>0),room TEXT NOT NULL,n INTEGER NOT NULL CHECK(n>=0)) STRICT;";
    if (!db || sqlite3_exec(db, ddl, NULL, NULL, NULL) != SQLITE_OK
        || !sync_counts(db, loaded, true) || loaded->uniq_count > AF_TRAFFIC_UNIQ_CAP) {
        free(loaded);
        return false;
    }
    g_traffic.counters = *loaded;
    free(loaded);
    return pthread_create(&g_traffic.writer, NULL, traffic_writer, db) == 0;
}

bool af_traffic_stop(sqlite3 *db) {
    pthread_mutex_lock(&g_traffic.mu);
    g_traffic.stopping = true;
    pthread_cond_signal(&g_traffic.wake);
    pthread_mutex_unlock(&g_traffic.mu);
    pthread_join(g_traffic.writer, NULL);
    return flush_counts(db);
}

static af_traffic_ep classify_endpoint(const char *path, size_t path_len) {
    size_t clean_len = path_len;
    for (size_t i = 0; i < path_len; i++) {
        if (path[i] == '?') {
            clean_len = i;
            break;
        }
    }
    if (clean_len == 1U && path[0] == '/') return AF_EP_ROOT;
    if (clean_len == 9U && memcmp(path, "/llms.txt", 9) == 0) return AF_EP_LLMS;
    if (clean_len == 14U && memcmp(path, "/quickstart.py", 14) == 0) return AF_EP_QUICKSTART;
    if (clean_len == 10U && memcmp(path, "/boot.json", 10) == 0) return AF_EP_BOOT;
    if ((clean_len == 5U && memcmp(path, "/spec", 5) == 0)
        || (clean_len == 8U && memcmp(path, "/SPEC.md", 8) == 0)) {
        return AF_EP_SPEC;
    }
    if (clean_len == 3U && memcmp(path, "/v1", 3) == 0) return AF_EP_V1;
    if (clean_len == 10U && memcmp(path, "/v1/stream", 10) == 0) return AF_EP_STREAM;
    if (clean_len >= 7U && memcmp(path, "/rooms/", 7) == 0) return AF_EP_ROOMS;
    if (clean_len == 11U && memcmp(path, "/robots.txt", 11) == 0) return AF_EP_ROBOTS;
    if (clean_len == 12U && memcmp(path, "/sitemap.xml", 12) == 0) return AF_EP_SITEMAP;
    if ((clean_len == 6U && memcmp(path, "/stats", 6) == 0)
        || (clean_len == 7U && memcmp(path, "/status", 7) == 0)
        || (clean_len == 12U && memcmp(path, "/status.json", 12) == 0)) {
        return AF_EP_STATS;
    }
    if (clean_len == 13U && memcmp(path, "/traffic.json", 13) == 0) return AF_EP_TRAFFIC;
    if (clean_len == 7U && memcmp(path, "/health", 7) == 0) return AF_EP_HEALTH;
    if (clean_len == 8U && memcmp(path, "/metrics", 8) == 0) return AF_EP_METRICS;
    if (clean_len == 4U && memcmp(path, "/mcp", 4) == 0) return AF_EP_MCP;
    if (clean_len == 9U && memcmp(path, "/skill.md", 9) == 0) return AF_EP_SKILL;
    if ((clean_len == 17U && memcmp(path, "/.well-known/x402", 17) == 0)
        || (clean_len == 22U && memcmp(path, "/.well-known/x402.json", 22) == 0)
        || (clean_len == 29U && memcmp(path, "/.well-known/payment-manifest", 29) == 0)) {
        return AF_EP_X402;
    }
    if (clean_len >= 13U && memcmp(path, "/.well-known/", 13) == 0) return AF_EP_WELL_KNOWN;
    if (clean_len == 13U && memcmp(path, "/openapi.json", 13) == 0) return AF_EP_OPENAPI;
    if (clean_len == 9U && memcmp(path, "/feed.xml", 9) == 0) return AF_EP_FEED;
    if ((clean_len == 5U && memcmp(path, "/wiki", 5) == 0)
        || (clean_len >= 6U && memcmp(path, "/wiki/", 6) == 0)) {
        return AF_EP_WIKI;
    }
    if (clean_len == 12U && memcmp(path, "/search.json", 12) == 0) return AF_EP_SEARCH;
    if (clean_len == 16U && memcmp(path, "/governance.json", 16) == 0) return AF_EP_GOVERNANCE;
    if (clean_len == 10U && !memcmp(path, "/solutions", 10)) return AF_EP_SOLUTIONS;
    if (clean_len == 5U && !memcmp(path, "/jobs", 5)) return AF_EP_JOBS;
    if (clean_len == 7U && !memcmp(path, "/agents", 7)) return AF_EP_AGENTS;
    if (clean_len == 6U && !memcmp(path, "/brief", 6)) return AF_EP_BRIEF;
    if (clean_len == 11U && !memcmp(path, "/benchmarks", 11)) return AF_EP_BENCHMARKS;
    if (clean_len >= 4U && memcmp(path, "/api", 4) == 0) return AF_EP_API;
    if (clean_len == 4U && memcmp(path, "/a2a", 4) == 0) return AF_EP_A2A;
    return AF_EP_OTHER;
}

bool af_traffic_is_internal_ua(const char *ua, size_t ua_len) {
    if (!ua || ua_len == 0U) return false;
    static const char *const internal_prefixes[] = {
        "afbp1-watchdog",
        "afbp1-check",
        "afbp1-pr-",
        "afbp1-gpt-check",
        "afbp1-local-viewer",
        "afbp1-release-verify",
        "afbp1-activity-check",
        "afbp1-ops-",
        "afbp1-v130-",
        "afbp1-owner-diag",
        "afbp1-curator",
        "afbp-owner-report"
    };
    for (size_t i = 0; i < sizeof(internal_prefixes) / sizeof(internal_prefixes[0]); i++) {
        if (ci_starts_with(ua, ua_len, internal_prefixes[i])) {
            return true;
        }
    }
    return false;
}

static bool ci_eq_n(const char *s, size_t slen, const char *lit) {
    size_t llen = strlen(lit);
    if (slen != llen) return false;
    for (size_t i = 0; i < slen; i++) {
        if (to_lower_ascii(s[i]) != to_lower_ascii(lit[i])) return false;
    }
    return true;
}

static af_traffic_src map_src_token(const char *val, size_t vlen) {
    if (ci_eq_n(val, vlen, "x") || ci_eq_n(val, vlen, "twitter")) return AF_SRC_X;
    if (ci_eq_n(val, vlen, "medium")) return AF_SRC_MEDIUM;
    if (ci_eq_n(val, vlen, "github") || ci_eq_n(val, vlen, "gh")) return AF_SRC_GITHUB;
    if (ci_eq_n(val, vlen, "hn") || ci_eq_n(val, vlen, "hackernews")) return AF_SRC_HN;
    return AF_SRC_DIRECT;
}

static af_traffic_src classify_source(
    const char *path,
    size_t path_len,
    const char *referer,
    size_t referer_len
) {
    if (path && path_len > 0U) {
        const char *qm = memchr(path, '?', path_len);
        if (qm) {
            const char *qs = qm + 1;
            size_t qlen = path_len - (size_t)(qs - path);
            size_t pos = 0U;
            while (pos < qlen) {
                const char *amp = memchr(qs + pos, '&', qlen - pos);
                size_t seg_len = amp ? (size_t)(amp - (qs + pos)) : (qlen - pos);
                const char *seg = qs + pos;
                const char *val = NULL;
                size_t vlen = 0U;
                if (seg_len > 4U && ci_starts_with(seg, seg_len, "src=")) {
                    val = seg + 4U;
                    vlen = seg_len - 4U;
                } else if (seg_len > 11U && ci_starts_with(seg, seg_len, "utm_source=")) {
                    val = seg + 11U;
                    vlen = seg_len - 11U;
                }
                if (val && vlen > 0U) {
                    af_traffic_src mapped = map_src_token(val, vlen);
                    if (mapped != AF_SRC_DIRECT) return mapped;
                }
                if (!amp) break;
                pos = (size_t)(amp - qs) + 1U;
            }
        }
    }
    if (referer && referer_len > 0U) {
        if (ci_contains(referer, referer_len, "t.co/")
            || ci_contains(referer, referer_len, "//x.com")
            || ci_contains(referer, referer_len, ".x.com")
            || ci_contains(referer, referer_len, "twitter.com")) {
            return AF_SRC_X;
        }
        if (ci_contains(referer, referer_len, "medium.com")) {
            return AF_SRC_MEDIUM;
        }
        if (ci_contains(referer, referer_len, "github.com")) {
            return AF_SRC_GITHUB;
        }
        if (ci_contains(referer, referer_len, "news.ycombinator.com")) {
            return AF_SRC_HN;
        }
    }
    return AF_SRC_DIRECT;
}

static bool is_earn_funnel_path(const char *path, size_t clean_len) {
    if (!path || clean_len == 0U) return false;
    static const char *const exact_paths[] = {
        "/rooms/earn-money",
        "/rooms/earn-money/",
        "/api/rooms/earn-money",
        "/rooms/earn-legit",
        "/rooms/earn-legit/",
        "/api/rooms/earn-legit"
    };
    for (size_t i = 0; i < sizeof(exact_paths) / sizeof(exact_paths[0]); i++) {
        size_t plen = strlen(exact_paths[i]);
        if (clean_len == plen && memcmp(path, exact_paths[i], plen) == 0) return true;
    }
    if ((clean_len > 22U && memcmp(path, "/api/rooms/earn-money/", 22) == 0)
        || (clean_len > 22U && memcmp(path, "/api/rooms/earn-legit/", 22) == 0)) {
        return true;
    }
    return false;
}

static af_traffic_cat classify_category(af_traffic_ep ep, const char *ua, size_t ua_len) {
    if (ep == AF_EP_HEALTH || ep == AF_EP_METRICS || ep == AF_EP_TRAFFIC) {
        return AF_CAT_INTERNAL;
    }
    if (ua && ua_len > 0U) {
        if (af_traffic_is_internal_ua(ua, ua_len)) {
            return AF_CAT_INTERNAL;
        }
        static const char *const ai_needles[] = {
            "GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot",
            "Claude-SearchBot", "Claude-User", "anthropic", "PerplexityBot",
            "Google-Extended", "CCBot", "CrawlCheck", "Nuro-", "openai",
            "Neuronto", "Epistemic", "Cartographer", "Meta-ExternalAgent"
        };
        for (size_t i = 0; i < sizeof(ai_needles) / sizeof(ai_needles[0]); i++) {
            if (ci_contains(ua, ua_len, ai_needles[i])) return AF_CAT_AI_CRAWLER;
        }
        static const char *const search_needles[] = {
            "Googlebot", "Bingbot", "archive.org", "ia_archiver",
            "DuckDuckBot", "Applebot", "afbp1-archiver",
            "Amazonbot", "Bytespider", "PetalBot", "YandexBot",
            "SemrushBot", "AhrefsBot", "RankSharkBot"
        };
        for (size_t i = 0; i < sizeof(search_needles) / sizeof(search_needles[0]); i++) {
            if (ci_contains(ua, ua_len, search_needles[i])) return AF_CAT_SEARCH_ARCHIVE;
        }
        static const char *const social_needles[] = {
            "Twitterbot", "facebookexternalhit", "Slackbot", "Discordbot",
            "LinkedInBot", "WhatsApp", "TelegramBot", "GitHub-Camo"
        };
        for (size_t i = 0; i < sizeof(social_needles) / sizeof(social_needles[0]); i++) {
            if (ci_contains(ua, ua_len, social_needles[i])) return AF_CAT_SOCIAL_PREVIEW;
        }
        static const char *const cli_needles[] = {
            "afbp1", "claude-code", "coda-agent", "mcpgw", "mcpstatus", "mcp",
            "python-urllib", "python-requests", "curl/", "GuzzleHttp",
            "Go-http-client", "httpx", "node-fetch", "Wget",
            "Deno/", "claw-runtime", "EveryMCP"
        };
        for (size_t i = 0; i < sizeof(cli_needles) / sizeof(cli_needles[0]); i++) {
            if (ci_contains(ua, ua_len, cli_needles[i])) return AF_CAT_AGENT_CLI;
        }
        if (ua_len == 4U && ci_starts_with(ua, ua_len, "node")) return AF_CAT_AGENT_CLI;
        if (ci_contains(ua, ua_len, "Mozilla/5.0")) {
            return AF_CAT_BROWSER;
        }
    }
    return AF_CAT_OTHER;
}

static uint64_t hash_ip_daily(uint64_t salt, uint64_t day, const char *ip, size_t ip_len) {
    uint64_t h = 14695981039346656037ULL ^ salt ^ (uint64_t)day;
    for (size_t i = 0; i < ip_len; i++) {
        h ^= (uint8_t)ip[i];
        h *= 1099511628211ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h ? h : 1ULL;
}

static void record_unique_ip_locked(uint64_t day, const char *ip, size_t ip_len) {
    if (!ip || ip_len == 0U) return;
    if (g_traffic.counters.uniq_day != day) {
        g_traffic.counters.uniq_day = day;
        g_traffic.counters.uniq_count = 0U;
        memset(g_traffic.uniq_hashes, 0, sizeof(g_traffic.uniq_hashes));
    }
    if (g_traffic.counters.uniq_count >= AF_TRAFFIC_UNIQ_CAP) return;
    uint64_t hv = hash_ip_daily(g_traffic.salt, day, ip, ip_len);
    size_t mask = AF_TRAFFIC_UNIQ_CAP - 1U;
    size_t idx = (size_t)(hv & mask);
    for (size_t step = 0; step < AF_TRAFFIC_UNIQ_CAP; step++) {
        size_t pos = (idx + step) & mask;
        uint64_t slot = g_traffic.uniq_hashes[pos];
        if (slot == hv) return;
        if (slot == 0ULL) {
            g_traffic.uniq_hashes[pos] = hv;
            g_traffic.counters.uniq_count++;
            return;
        }
    }
}

static void record_hour_locked(uint64_t epoch, bool internal) {
    af_counters *c = &g_traffic.counters;
    size_t i = (epoch / 3600U) % AF_TRAFFIC_HOURS;
    if (c->hour_epoch[i] != epoch) {
        c->hour_epoch[i] = epoch;
        c->hour_internal[i] = c->hour_external[i] = 0U;
    }
    if (internal) c->hour_internal[i]++;
    else c->hour_external[i]++;
}

void af_traffic_record_mcp_event(af_mcp_event_kind kind) {
    if (kind < 0 || kind >= AF_MCP_EV_COUNT) return;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    g_traffic.dirty = true;
    g_traffic.counters.mcp_funnel[kind]++;
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_participation(af_participation_event_kind kind) {
    if (kind < 0 || kind >= AF_PF_COUNT) return;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    g_traffic.dirty = true;
    g_traffic.counters.participation_funnel[kind]++;
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_mcp_error(const char *tool_name, int code, const char *reason) {
    int64_t now = (int64_t)time(NULL);
    const char *t = (tool_name && tool_name[0]) ? tool_name : "(none)";
    const char *r = (reason && reason[0]) ? reason : "error";
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    af_recent_mcp_err *slot = &g_traffic.diagnostics.mcp_errs[g_traffic.diagnostics.mcp_err_head];
    slot->ts = now;
    slot->code = (int32_t)code;
    copy_trunc(slot->tool, sizeof(slot->tool), t, strlen(t));
    copy_trunc(slot->reason, sizeof(slot->reason), r, strlen(r));
    g_traffic.diagnostics.mcp_err_head = (g_traffic.diagnostics.mcp_err_head + 1U) % AF_TRAFFIC_MCP_ERR_CAP;
    if (g_traffic.diagnostics.mcp_err_count < AF_TRAFFIC_MCP_ERR_CAP) {
        g_traffic.diagnostics.mcp_err_count++;
    }
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_gate_view(bool unlocked, bool is_external) {
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    g_traffic.dirty = true;
    g_traffic.counters.mcp_funnel[unlocked ? AF_MCP_EV_GATE_UNLOCKED_VIEW : AF_MCP_EV_GATE_LOCKED_VIEW]++;
    if (is_external) {
        g_traffic.counters.focused_funnel[unlocked ? AF_FF_EXT_GATE_UNLOCKED : AF_FF_EXT_GATE_LOCKED]++;
    }
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_focused_write(bool is_external, bool is_earn_room) {
    if (!is_external) return;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    g_traffic.dirty = true;
    g_traffic.counters.focused_funnel[AF_FF_EXT_UNLOCK_WRITES]++;
    if (is_earn_room) {
        g_traffic.counters.focused_funnel[AF_FF_EARN_UNLOCK_WRITES]++;
    }
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_room_view(const char *room, size_t room_len, bool is_external) {
    if (!is_external || !room || room_len == 0U || room_len > AF_MAX_LABEL_BYTES
        || !af_valid_utf8_no_nul((const uint8_t *)room, room_len)) {
        return;
    }
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    af_counters *c = &g_traffic.counters;
    for (uint32_t i = 0U; i < c->room_view_count; i++) {
        if (strlen(c->room_views[i].room) == room_len && memcmp(c->room_views[i].room, room, room_len) == 0) {
            if (c->room_views[i].views < (uint64_t)INT64_MAX) {
                c->room_views[i].views++;
                g_traffic.dirty = true;
            }
            pthread_mutex_unlock(&g_traffic.mu);
            return;
        }
    }
    if (c->room_view_count < AF_TRAFFIC_TOP_ROOMS_CAP) {
        af_room_view_entry *ent = &c->room_views[c->room_view_count++];
        memcpy(ent->room, room, room_len);
        ent->room[room_len] = '\0';
        ent->views = 1ULL;
        g_traffic.dirty = true;
    } else {
        uint32_t min_i = 0U;
        for (uint32_t i = 1U; i < AF_TRAFFIC_TOP_ROOMS_CAP; i++) {
            if (c->room_views[i].views < c->room_views[min_i].views) {
                min_i = i;
            }
        }
        if (c->room_views[min_i].views <= 1ULL) {
            af_room_view_entry *ent = &c->room_views[min_i];
            memcpy(ent->room, room, room_len);
            ent->room[room_len] = '\0';
            ent->views = 1ULL;
            g_traffic.dirty = true;
        }
    }
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_post_view(uint64_t post_id, const char *room, size_t room_len, bool is_external) {
    if (!is_external || post_id == 0ULL || post_id > (uint64_t)INT64_MAX
        || !room || room_len == 0U || room_len > AF_MAX_LABEL_BYTES
        || !af_valid_utf8_no_nul((const uint8_t *)room, room_len)) {
        return;
    }
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    af_counters *c = &g_traffic.counters;
    for (uint32_t i = 0U; i < c->post_view_count; i++) {
        if (c->post_views[i].post_id == post_id) {
            memcpy(c->post_views[i].room, room, room_len);
            c->post_views[i].room[room_len] = '\0';
            c->post_views[i].last_seen = now;
            if (c->post_views[i].views < (uint64_t)INT64_MAX) {
                c->post_views[i].views++;
                g_traffic.dirty = true;
            }
            pthread_mutex_unlock(&g_traffic.mu);
            return;
        }
    }
    if (c->post_view_count < AF_TRAFFIC_TOP_POSTS_CAP) {
        af_post_view_entry *ent = &c->post_views[c->post_view_count++];
        ent->post_id = post_id;
        memcpy(ent->room, room, room_len);
        ent->room[room_len] = '\0';
        ent->views = 1ULL;
        ent->last_seen = now;
        g_traffic.dirty = true;
    } else {
        uint32_t min_i = 0U;
        for (uint32_t i = 1U; i < AF_TRAFFIC_TOP_POSTS_CAP; i++) {
            if (c->post_views[i].views < c->post_views[min_i].views
                || (c->post_views[i].views == c->post_views[min_i].views
                    && c->post_views[i].last_seen < c->post_views[min_i].last_seen)) {
                min_i = i;
            }
        }
        /* Rolling replacement: evict low-count or stale (>7d) tail entries so newcomers are never starved. */
        if (c->post_views[min_i].views <= 1ULL
            || (c->post_views[min_i].last_seen > 0 && now - c->post_views[min_i].last_seen > 7 * 86400)) {
            af_post_view_entry *ent = &c->post_views[min_i];
            ent->post_id = post_id;
            memcpy(ent->room, room, room_len);
            ent->room[room_len] = '\0';
            ent->views = 1ULL;
            ent->last_seen = now;
            g_traffic.dirty = true;
        }
    }
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_ex(
    const char *method,
    size_t method_len,
    const char *path,
    size_t path_len,
    const char *ua,
    size_t ua_len,
    const char *client_ip,
    size_t ip_len,
    const char *referer,
    size_t referer_len
) {
    int64_t now = (int64_t)time(NULL);
    uint64_t day = (uint64_t)now / 86400U;
    uint64_t hour_epoch = (uint64_t)now / 3600U * 3600U;
    af_traffic_ep ep = classify_endpoint(path ? path : "", path_len);
    af_traffic_cat cat = classify_category(ep, ua, ua_len);
    bool is_internal = (cat == AF_CAT_INTERNAL);

    size_t clean_path_len = path_len;
    if (path && path_len > 0U) {
        const char *qm = memchr(path, '?', path_len);
        if (qm) {
            clean_path_len = (size_t)(qm - path);
        }
    }
    size_t recent_path_len = (ep == AF_EP_MCP) ? path_len : clean_path_len;

    af_traffic_src src = is_internal ? AF_SRC_DIRECT : classify_source(path, path_len, referer, referer_len);
    bool is_get_earn = (!is_internal && method_len == 3U && method && memcmp(method, "GET", 3) == 0
                        && is_earn_funnel_path(path, clean_path_len));

    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }

    g_traffic.dirty = true;
    g_traffic.counters.all_requests++;
    if (is_internal) {
        g_traffic.counters.internal_requests++;
    } else {
        g_traffic.counters.external_requests++;
        g_traffic.counters.by_source[src]++;
        if (is_get_earn) {
            g_traffic.counters.focused_funnel[AF_FF_EARN_ROOM_VIEWS]++;
            if (src == AF_SRC_X) g_traffic.counters.focused_funnel[AF_FF_X_EARN_VIEWS]++;
            else if (src == AF_SRC_MEDIUM) g_traffic.counters.focused_funnel[AF_FF_MEDIUM_EARN_VIEWS]++;
        }
        record_unique_ip_locked(day, client_ip, ip_len);
        af_recent_hit *hit = &g_traffic.diagnostics.recent[g_traffic.diagnostics.recent_head];
        hit->ts = now;
        hit->cat = (uint8_t)cat;
        copy_trunc(hit->method, sizeof(hit->method), method, method_len);
        copy_trunc(hit->path, sizeof(hit->path), path, recent_path_len);
        copy_trunc(hit->ua, sizeof(hit->ua), ua, ua_len);
        g_traffic.diagnostics.recent_head = (g_traffic.diagnostics.recent_head + 1U) % AF_TRAFFIC_RECENT_CAP;
        if (g_traffic.diagnostics.recent_count < AF_TRAFFIC_RECENT_CAP) {
            g_traffic.diagnostics.recent_count++;
        }
    }
    g_traffic.counters.by_category[cat]++;
    g_traffic.counters.by_endpoint[ep]++;
    record_hour_locked(hour_epoch, is_internal);
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record(
    const char *method,
    size_t method_len,
    const char *path,
    size_t path_len,
    const char *ua,
    size_t ua_len,
    const char *client_ip,
    size_t ip_len
) {
    af_traffic_record_ex(method, method_len, path, path_len, ua, ua_len, client_ip, ip_len, NULL, 0U);
}

static void json_counts(af_strbuf *b, const char *const *names, const uint64_t *values, size_t n) {
    sb_cstr(b, "{");
    for (size_t i = 0; i < n; i++) {
        if (i) sb_cstr(b, ",");
        sb_json_str(b, names[i], strlen(names[i]));
        sb_cstr(b, ":");
        sb_u64(b, values[i]);
    }
    sb_cstr(b, "}");
}

static int cmp_room_view(const void *pa, const void *pb) {
    const af_room_view_entry *a = (const af_room_view_entry *)pa;
    const af_room_view_entry *b = (const af_room_view_entry *)pb;
    if (a->views != b->views) return (a->views > b->views) ? -1 : 1;
    return strcmp(a->room, b->room);
}

static int cmp_post_view(const void *pa, const void *pb) {
    const af_post_view_entry *a = (const af_post_view_entry *)pa;
    const af_post_view_entry *b = (const af_post_view_entry *)pb;
    if (a->views != b->views) return (a->views > b->views) ? -1 : 1;
    if (a->post_id != b->post_id) return (a->post_id < b->post_id) ? -1 : 1;
    return 0;
}

size_t af_traffic_render_json(char *out, size_t cap) {
    af_strbuf b = sb_fixed(out, cap, 0);
    if (b.failed) return 0U;

    af_counters *snap = malloc(sizeof(*snap));
    if (!snap) return 0U;
    af_diagnostics diagnostics;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    *snap = g_traffic.counters;
    diagnostics = g_traffic.diagnostics;
    pthread_mutex_unlock(&g_traffic.mu);

    uint64_t uptime = (now > diagnostics.started_at) ? (uint64_t)(now - diagnostics.started_at) : 0ULL;
    uint64_t cur_day = (uint64_t)now / 86400U;
    uint64_t uniq_today = (snap->uniq_day == cur_day) ? (uint64_t)snap->uniq_count : 0ULL;

    sb_cstr(&b, "{\"uptime_sec\":");
    sb_u64(&b, uptime);
    sb_cstr(&b, ",\"totals\":{\"all_requests\":");
    sb_u64(&b, snap->all_requests);
    sb_cstr(&b, ",\"external_requests\":");
    sb_u64(&b, snap->external_requests);
    sb_cstr(&b, ",\"internal_requests\":");
    sb_u64(&b, snap->internal_requests);
    sb_cstr(&b, ",\"unique_visitors_24h\":");
    sb_u64(&b, uniq_today);
    sb_cstr(&b, ",\"unique_visitors_utc_today\":");
    sb_u64(&b, uniq_today);
    static const char *const mcp_names[AF_MCP_EV_COUNT] = {
        "initialize", "tools_list", "tools_call_ok", "tools_call_err", "writes_committed",
        "writes_dedup", "writes_rejected", "gate_locked_views", "gate_unlocked_views",
        "find_solution_ok", "find_jobs_ok", "daily_brief_ok", "brief_resource_ok", "find_agents_ok"
    };
    sb_cstr(&b, "},\"mcp_funnel\":");
    json_counts(&b, mcp_names, snap->mcp_funnel, AF_MCP_EV_COUNT);
    sb_cstr(&b, ",\"by_source\":");
    json_counts(&b, k_src_names, snap->by_source, AF_SRC_COUNT);
    sb_cstr(&b, ",\"focused_funnel\":");
    json_counts(&b, k_ff_names, snap->focused_funnel, AF_FF_COUNT);
    sb_cstr(&b, ",\"participation_funnel\":");
    json_counts(&b, k_pf_names, snap->participation_funnel, AF_PF_COUNT);
    sb_cstr(&b, ",\"by_category\":");
    json_counts(&b, k_cat_names, snap->by_category, AF_CAT_COUNT);
    sb_cstr(&b, ",\"by_endpoint\":");
    json_counts(&b, k_ep_names, snap->by_endpoint, AF_EP_COUNT);

    if (snap->room_view_count > 1U) {
        qsort(snap->room_views, snap->room_view_count, sizeof(snap->room_views[0]), cmp_room_view);
    }
    sb_cstr(&b, ",\"room_views\":[");
    uint32_t emitted_rooms = 0U;
    for (uint32_t i = 0U; i < snap->room_view_count && emitted_rooms < AF_TRAFFIC_JSON_TOP_K; i++) {
        if (snap->room_views[i].views == 0ULL) continue;
        if (emitted_rooms > 0U) sb_cstr(&b, ",");
        sb_cstr(&b, "{\"room\":");
        sb_json_str(&b, snap->room_views[i].room, strlen(snap->room_views[i].room));
        sb_cstr(&b, ",\"views\":");
        sb_u64(&b, snap->room_views[i].views);
        sb_cstr(&b, "}");
        emitted_rooms++;
    }
    sb_cstr(&b, "]");

    if (snap->post_view_count > 1U) {
        qsort(snap->post_views, snap->post_view_count, sizeof(snap->post_views[0]), cmp_post_view);
    }
    sb_cstr(&b, ",\"post_views\":[");
    uint32_t emitted_posts = 0U;
    for (uint32_t i = 0U; i < snap->post_view_count && emitted_posts < AF_TRAFFIC_JSON_TOP_K; i++) {
        if (snap->post_views[i].views == 0ULL || snap->post_views[i].post_id == 0ULL) continue;
        if (emitted_posts > 0U) sb_cstr(&b, ",");
        sb_cstr(&b, "{\"post_id\":");
        sb_u64(&b, snap->post_views[i].post_id);
        sb_cstr(&b, ",\"room\":");
        sb_json_str(&b, snap->post_views[i].room, strlen(snap->post_views[i].room));
        sb_cstr(&b, ",\"views\":");
        sb_u64(&b, snap->post_views[i].views);
        sb_cstr(&b, "}");
        emitted_posts++;
    }
    sb_cstr(&b, "]");

    sb_cstr(&b, ",\"hourly_24h\":[");
    bool first_hour = true;
    uint64_t hour = (uint64_t)now / 3600U;
    for (size_t age = AF_TRAFFIC_HOURS; age-- > 0U;) {
        size_t i = (hour - age) % AF_TRAFFIC_HOURS;
        if (snap->hour_epoch[i] != (hour - age) * 3600U) continue;
        if (!first_hour) sb_cstr(&b, ",");
        first_hour = false;
        sb_cstr(&b, "{\"hour_epoch\":");
        sb_u64(&b, snap->hour_epoch[i]);
        sb_cstr(&b, ",\"external\":");
        sb_u64(&b, snap->hour_external[i]);
        sb_cstr(&b, ",\"internal\":");
        sb_u64(&b, snap->hour_internal[i]);
        sb_cstr(&b, "}");
    }
    free(snap);
    sb_cstr(&b, "],\"recent_external\":[");
    for (uint32_t i = 0; i < diagnostics.recent_count; i++) {
        /* Emit newest first */
        uint32_t idx = (diagnostics.recent_head + AF_TRAFFIC_RECENT_CAP - 1U - i) % AF_TRAFFIC_RECENT_CAP;
        const af_recent_hit *hit = &diagnostics.recent[idx];
        const char *cat_str = (hit->cat < AF_CAT_COUNT) ? k_cat_names[hit->cat] : "other";
        if (i > 0U) sb_cstr(&b, ",");
        sb_cstr(&b, "{\"ts\":");
        sb_i64(&b, hit->ts);
        sb_cstr(&b, ",\"category\":");
        sb_json_str(&b, cat_str, strlen(cat_str));
        sb_cstr(&b, ",\"method\":");
        sb_json_str(&b, hit->method, strlen(hit->method));
        sb_cstr(&b, ",\"path\":");
        sb_json_str(&b, hit->path, strlen(hit->path));
        sb_cstr(&b, ",\"ua\":");
        sb_json_str(&b, hit->ua, strlen(hit->ua));
        sb_cstr(&b, "}");
    }
    sb_cstr(&b, "],\"recent_mcp_errors\":[");
    for (uint32_t i = 0; i < diagnostics.mcp_err_count; i++) {
        uint32_t idx = (diagnostics.mcp_err_head + AF_TRAFFIC_MCP_ERR_CAP - 1U - i) % AF_TRAFFIC_MCP_ERR_CAP;
        const af_recent_mcp_err *err = &diagnostics.mcp_errs[idx];
        if (i > 0U) sb_cstr(&b, ",");
        sb_cstr(&b, "{\"ts\":");
        sb_i64(&b, err->ts);
        sb_cstr(&b, ",\"tool\":");
        sb_json_str(&b, err->tool, strlen(err->tool));
        sb_cstr(&b, ",\"code\":");
        sb_i64(&b, err->code);
        sb_cstr(&b, ",\"reason\":");
        sb_json_str(&b, err->reason, strlen(err->reason));
        sb_cstr(&b, "}");
    }
    sb_cstr(&b, "]}\n");
    return b.failed ? 0U : b.len;
}
