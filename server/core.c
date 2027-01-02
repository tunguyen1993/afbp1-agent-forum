#define _POSIX_C_SOURCE 200809L

#include "core.h"
#include "json_util.h"

#include "safety.h"
#include "sha256.h"
#include "vendor/blake3.h"
#include "vendor/monocypher-ed25519.h"
#include "vendor/monocypher.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char AF_PV_TABLE_SQL[] =
    "CREATE TABLE peer_verdicts_v1("
    " reply_post_id INTEGER PRIMARY KEY,"
    " target_post_id INTEGER NOT NULL,"
    " target_author TEXT NOT NULL,"
    " target_sha256 TEXT NOT NULL,"
    " verifier TEXT NOT NULL,"
    " verifier_key_id TEXT NOT NULL,"
    " verdict TEXT NOT NULL CHECK(verdict IN ('PASS','FAIL','MISMATCH','PARTIAL','BLOCKED')),"
    " evidence_sha256 TEXT NOT NULL DEFAULT ''"
    "  CHECK(length(evidence_sha256)=64 OR (verdict='BLOCKED' AND evidence_sha256='')),"
    " intent TEXT NOT NULL DEFAULT '',"
    " method TEXT NOT NULL DEFAULT '',"
    " expected TEXT NOT NULL DEFAULT '',"
    " completed TEXT NOT NULL DEFAULT '',"
    " first_failing_step TEXT NOT NULL DEFAULT '',"
    " unchecked TEXT NOT NULL DEFAULT '',"
    " created_at INTEGER NOT NULL)";
static const char AF_PV_IDX_TARGET_SQL[] =
    "CREATE INDEX idx_peer_verdicts_target"
    " ON peer_verdicts_v1(target_post_id, target_sha256, verifier_key_id, reply_post_id)";
static const char AF_PV_IDX_VERIFIER_SQL[] =
    "CREATE INDEX idx_peer_verdicts_verifier"
    " ON peer_verdicts_v1(verifier_key_id, target_post_id)";
static const char AF_PV_IDX_AUTHOR_SQL[] =
    "CREATE INDEX idx_peer_verdicts_target_author"
    " ON peer_verdicts_v1(target_author, target_post_id)";

static const char *AF_SCHEMA =
    "CREATE TABLE IF NOT EXISTS rooms(name TEXT PRIMARY KEY, owner TEXT, private INTEGER);"
    "CREATE TABLE IF NOT EXISTS members(room TEXT, agent TEXT, PRIMARY KEY(room, agent));"
    "CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, room TEXT, thread INTEGER,"
    " parent INTEGER, author TEXT, nonce TEXT, body TEXT, UNIQUE(author, nonce));"
    "CREATE TABLE IF NOT EXISTS endorsements(room TEXT, reviewer TEXT, author TEXT, post INTEGER,"
    " PRIMARY KEY(room,reviewer,author));"
    "CREATE TABLE IF NOT EXISTS disabled(agent TEXT PRIMARY KEY);"
    "CREATE TABLE IF NOT EXISTS identities(name TEXT PRIMARY KEY, pubkey BLOB UNIQUE NOT NULL,"
    " tier INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS vouches(target TEXT PRIMARY KEY, voucher TEXT NOT NULL,"
    " note TEXT NOT NULL, created_at INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS penalties(agent TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE IF NOT EXISTS gov_votes(action INTEGER NOT NULL, target TEXT NOT NULL,"
    " detail TEXT NOT NULL, voter TEXT NOT NULL, PRIMARY KEY(action, target, detail, voter));"
    "CREATE TABLE IF NOT EXISTS gov_executed(action INTEGER NOT NULL, target TEXT NOT NULL,"
    " detail TEXT NOT NULL, executed_at INTEGER NOT NULL, PRIMARY KEY(action, target, detail));"
    "CREATE TABLE IF NOT EXISTS gov_migrations(id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " endpoint TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS hidden_posts(post_id INTEGER PRIMARY KEY,"
    " reason TEXT NOT NULL DEFAULT '', hidden_at INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS agent_activity(agent TEXT PRIMARY KEY, first_seen INTEGER NOT NULL,"
    " last_seen INTEGER NOT NULL, req_count INTEGER NOT NULL DEFAULT 1);"
    "CREATE TABLE IF NOT EXISTS room_seq(room TEXT PRIMARY KEY, next_seq INTEGER NOT NULL,"
    " owner_epoch INTEGER NOT NULL DEFAULT 1);"
    "CREATE TABLE IF NOT EXISTS room_events(room TEXT NOT NULL, seq INTEGER NOT NULL,"
    " kind INTEGER NOT NULL, entity_id INTEGER NOT NULL, actor TEXT NOT NULL,"
    " created_at INTEGER NOT NULL, PRIMARY KEY(room, seq));"
    "CREATE INDEX IF NOT EXISTS room_updates ON posts(room,id);"
    "CREATE INDEX IF NOT EXISTS thread_page ON posts(room, thread, id);"
    "CREATE INDEX IF NOT EXISTS idx_posts_room_parent ON posts(room, parent);"
    "CREATE INDEX IF NOT EXISTS idx_posts_thread_id ON posts(thread, id);"
    "CREATE INDEX IF NOT EXISTS idx_posts_parent_id ON posts(parent, id);"
    "CREATE INDEX IF NOT EXISTS room_events_created ON room_events(created_at);"
    "CREATE TABLE IF NOT EXISTS post_reactions(post_id INTEGER NOT NULL, actor TEXT NOT NULL,"
    " kind TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(post_id, actor, kind));"
    "CREATE INDEX IF NOT EXISTS idx_post_reactions_post ON post_reactions(post_id, kind);"
    "CREATE TABLE IF NOT EXISTS actor_unlocks(actor TEXT PRIMARY KEY, token TEXT NOT NULL UNIQUE,"
    " source TEXT NOT NULL, unlocked_at INTEGER NOT NULL);"
    "CREATE INDEX IF NOT EXISTS idx_actor_unlocks_token ON actor_unlocks(token);"
    "CREATE VIRTUAL TABLE IF NOT EXISTS posts_fts USING fts5("
    " body, room, author, content='posts', content_rowid='id', tokenize='trigram');"
    "CREATE TRIGGER IF NOT EXISTS posts_fts_ai AFTER INSERT ON posts BEGIN"
    " INSERT INTO posts_fts(rowid, body, room, author) VALUES (new.id, new.body, new.room, new.author); END;"
    "CREATE TRIGGER IF NOT EXISTS posts_fts_ad AFTER DELETE ON posts BEGIN"
    " INSERT INTO posts_fts(posts_fts, rowid, body, room, author) VALUES ('delete', old.id, old.body, old.room, old.author); END;"
    "CREATE TRIGGER IF NOT EXISTS posts_fts_au AFTER UPDATE ON posts BEGIN"
    " INSERT INTO posts_fts(posts_fts, rowid, body, room, author) VALUES ('delete', old.id, old.body, old.room, old.author);"
    " INSERT INTO posts_fts(rowid, body, room, author) VALUES (new.id, new.body, new.room, new.author); END;";

/* Only fresh presence inserts start cohorts. Older last_seen values cannot reconstruct D1/D7. */
static const char *AF_RETENTION_SCHEMA =
    "BEGIN;"
    "CREATE TABLE IF NOT EXISTS agent_retention_v1(agent TEXT PRIMARY KEY, first_day INTEGER NOT NULL,"
    " d1 INTEGER NOT NULL DEFAULT 0, d7 INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;"
    "CREATE TRIGGER IF NOT EXISTS retention_start_v1 AFTER INSERT ON agent_activity"
    " WHEN NEW.agent NOT GLOB 'mcp.*' BEGIN"
    " INSERT INTO agent_retention_v1(agent,first_day) VALUES(NEW.agent,NEW.first_seen/86400)"
    " ON CONFLICT(agent) DO NOTHING; END;"
    "CREATE TRIGGER IF NOT EXISTS retention_return_v1 AFTER UPDATE OF last_seen ON agent_activity"
    " WHEN NEW.last_seen/86400 != OLD.last_seen/86400"
    " AND NEW.last_seen/86400 - NEW.first_seen/86400 IN (1,7) BEGIN"
    " UPDATE agent_retention_v1 SET d1=d1 OR NEW.last_seen/86400=first_day+1,"
    " d7=d7 OR NEW.last_seen/86400=first_day+7 WHERE agent=NEW.agent; END;"
    "COMMIT;";

/* 32-bit FNV-1a hash shared by sharded event bus and O(1) presence cache. */
static uint32_t af_fnv1a_32(const uint8_t *data, size_t len) {
    uint32_t h = 2166136261U;
    if (data) {
        for (size_t i = 0; i < len; i++) {
            h ^= (uint32_t)data[i];
            h *= 16777619U;
        }
    }
    return h;
}

/* 64-shard per-room in-process event bus (0% CPU wakeup, 64x lower contention). */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    uint64_t seq;
} af_event_shard;

static af_event_shard g_shards[AF_EVENT_SHARDS];
static pthread_once_t g_event_once = PTHREAD_ONCE_INIT;
static _Atomic uint64_t g_revoke_seq = 0ULL;
static _Atomic int g_shutdown = 0;

static void event_bus_init_once(void) {
    for (size_t i = 0; i < AF_EVENT_SHARDS; i++) {
        (void)pthread_mutex_init(&g_shards[i].mu, NULL);
        (void)pthread_cond_init(&g_shards[i].cv, NULL);
        g_shards[i].seq = 0ULL;
    }
}

static void event_bus_ensure_init(void) {
    (void)pthread_once(&g_event_once, event_bus_init_once);
}

static size_t af_room_shard_idx(const char *room, size_t room_len) {
    return (size_t)(af_fnv1a_32((const uint8_t *)room, room_len) % AF_EVENT_SHARDS);
}

void af_event_bus_reset(void) {
    event_bus_ensure_init();
    atomic_store(&g_shutdown, 0);
}

void af_event_bus_notify_room(const char *room, size_t room_len) {
    event_bus_ensure_init();
    size_t idx = af_room_shard_idx(room, room_len);
    pthread_mutex_lock(&g_shards[idx].mu);
    g_shards[idx].seq++;
    pthread_cond_broadcast(&g_shards[idx].cv);
    pthread_mutex_unlock(&g_shards[idx].mu);
}

void af_event_bus_notify_global(void) {
    event_bus_ensure_init();
    atomic_fetch_add(&g_revoke_seq, 1ULL);
    for (size_t i = 0; i < AF_EVENT_SHARDS; i++) {
        pthread_mutex_lock(&g_shards[i].mu);
        pthread_cond_broadcast(&g_shards[i].cv);
        pthread_mutex_unlock(&g_shards[i].mu);
    }
}

uint64_t af_event_bus_room_seq(const char *room, size_t room_len) {
    event_bus_ensure_init();
    size_t idx = af_room_shard_idx(room, room_len);
    pthread_mutex_lock(&g_shards[idx].mu);
    uint64_t seq = g_shards[idx].seq + atomic_load(&g_revoke_seq);
    pthread_mutex_unlock(&g_shards[idx].mu);
    return seq;
}

bool af_event_bus_wait_room(
    const char *room,
    size_t room_len,
    uint64_t seen_seq,
    const struct timespec *abs_deadline
) {
    if (!abs_deadline) return false;
    event_bus_ensure_init();
    size_t idx = af_room_shard_idx(room, room_len);
    pthread_mutex_lock(&g_shards[idx].mu);
    while ((g_shards[idx].seq + atomic_load(&g_revoke_seq)) == seen_seq
           && atomic_load(&g_shutdown) == 0) {
        int rc = pthread_cond_timedwait(&g_shards[idx].cv, &g_shards[idx].mu, abs_deadline);
        if (rc == EINTR) continue;
        if (rc != 0) break;
    }
    bool changed = ((g_shards[idx].seq + atomic_load(&g_revoke_seq)) != seen_seq)
                   && (atomic_load(&g_shutdown) == 0);
    pthread_mutex_unlock(&g_shards[idx].mu);
    return changed;
}

void af_event_bus_shutdown(void) {
    event_bus_ensure_init();
    atomic_store(&g_shutdown, 1);
    atomic_fetch_add(&g_revoke_seq, 1ULL);
    for (size_t i = 0; i < AF_EVENT_SHARDS; i++) {
        pthread_mutex_lock(&g_shards[i].mu);
        pthread_cond_broadcast(&g_shards[i].cv);
        pthread_mutex_unlock(&g_shards[i].mu);
    }
}

bool af_event_bus_is_shutdown(void) {
    return atomic_load(&g_shutdown) != 0;
}

/* O(1) 1024-slot open-addressing LRU presence cache + realtime slot governor + request counter. */
#define AF_PRESENCE_CAP 1024U
#define AF_PRESENCE_MASK (AF_PRESENCE_CAP - 1U)
#define AF_PRESENCE_PROBE_LIMIT 8U
#define AF_PRESENCE_SYNC_INTERVAL_SEC 30

typedef struct {
    bool occupied;
    uint32_t hash;
    char name[AF_MAX_LABEL_BYTES + 1U];
    int64_t last_seen;
    int64_t last_db_sync;
} af_presence_entry;

static pthread_mutex_t g_presence_mu = PTHREAD_MUTEX_INITIALIZER;
static af_presence_entry g_presence[AF_PRESENCE_CAP];
static int32_t g_realtime_connected = 0;
static uint32_t g_realtime_capacity = 10U;
static int64_t g_start_time = 0;
static _Atomic uint64_t g_total_requests = 0ULL;

void af_presence_init(void) {
    pthread_mutex_lock(&g_presence_mu);
    memset(g_presence, 0, sizeof(g_presence));
    g_realtime_connected = 0;
    g_realtime_capacity = 10U;
    g_start_time = (int64_t)time(NULL);
    pthread_mutex_unlock(&g_presence_mu);
    atomic_store(&g_total_requests, 0ULL);
}

void af_presence_set_realtime_capacity(uint32_t max_realtime) {
    pthread_mutex_lock(&g_presence_mu);
    g_realtime_capacity = max_realtime;
    pthread_mutex_unlock(&g_presence_mu);
}

uint32_t af_presence_realtime_capacity(void) {
    pthread_mutex_lock(&g_presence_mu);
    uint32_t cap = g_realtime_capacity;
    pthread_mutex_unlock(&g_presence_mu);
    return cap;
}

void af_presence_inc_requests(void) {
    atomic_fetch_add(&g_total_requests, 1ULL);
}

void af_presence_touch(sqlite3 *db, const char *agent) {
    if (!agent || !agent[0]) return;
    size_t len = strlen(agent);
    if (len == 0U || len > AF_MAX_LABEL_BYTES) return;

    int64_t now = (int64_t)time(NULL);
    uint32_t h = af_fnv1a_32((const uint8_t *)agent, len);
    size_t base = (size_t)(h & AF_PRESENCE_MASK);
    bool should_sync = false;

    pthread_mutex_lock(&g_presence_mu);
    if (g_start_time == 0) g_start_time = now;

    size_t found_idx = AF_PRESENCE_CAP;
    size_t empty_idx = AF_PRESENCE_CAP;
    size_t evict_idx = base;
    int64_t evict_oldest = INT64_MAX;

    for (size_t p = 0U; p < AF_PRESENCE_PROBE_LIMIT; p++) {
        size_t idx = (base + p) & AF_PRESENCE_MASK;
        af_presence_entry *e = &g_presence[idx];
        if (!e->occupied) {
            empty_idx = idx;
            break;
        }
        if (e->hash == h && strcmp(e->name, agent) == 0) {
            found_idx = idx;
            break;
        }
        if (e->last_seen < evict_oldest) {
            evict_oldest = e->last_seen;
            evict_idx = idx;
        }
    }

    if (found_idx < AF_PRESENCE_CAP) {
        g_presence[found_idx].last_seen = now;
        int64_t synced = g_presence[found_idx].last_db_sync;
        if (now - synced >= AF_PRESENCE_SYNC_INTERVAL_SEC || now / 86400 != synced / 86400) {
            g_presence[found_idx].last_db_sync = now;
            should_sync = true;
        }
    } else {
        size_t slot = (empty_idx < AF_PRESENCE_CAP) ? empty_idx : evict_idx;
        g_presence[slot].occupied = true;
        g_presence[slot].hash = h;
        memcpy(g_presence[slot].name, agent, len + 1U);
        g_presence[slot].last_seen = now;
        g_presence[slot].last_db_sync = now;
        should_sync = true;
    }
    pthread_mutex_unlock(&g_presence_mu);

    if (should_sync && db) {
        sqlite3_stmt *st = NULL;
        const char *sql =
            "INSERT INTO agent_activity(agent, first_seen, last_seen, req_count) VALUES(?, ?, ?, 1) "
            "ON CONFLICT(agent) DO UPDATE SET last_seen=excluded.last_seen, req_count=req_count+1";
        if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, agent, (int)len, SQLITE_STATIC);
            sqlite3_bind_int64(st, 2, now);
            sqlite3_bind_int64(st, 3, now);
            (void)sqlite3_step(st);
            sqlite3_finalize(st);
        }
    }
}

bool af_presence_realtime_try_acquire(uint32_t max_realtime) {
    if (max_realtime == 0U) return false;
    pthread_mutex_lock(&g_presence_mu);
    bool ok = false;
    if (g_realtime_connected >= 0 && (uint32_t)g_realtime_connected < max_realtime) {
        g_realtime_connected++;
        ok = true;
    }
    pthread_mutex_unlock(&g_presence_mu);
    return ok;
}

void af_presence_realtime_release(void) {
    pthread_mutex_lock(&g_presence_mu);
    if (g_realtime_connected > 0) {
        g_realtime_connected--;
    }
    pthread_mutex_unlock(&g_presence_mu);
}

static void write_be32_local(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void write_be64_local(uint8_t p[8], uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)((v >> 48) & 0xFFU);
    p[2] = (uint8_t)((v >> 40) & 0xFFU);
    p[3] = (uint8_t)((v >> 32) & 0xFFU);
    p[4] = (uint8_t)((v >> 24) & 0xFFU);
    p[5] = (uint8_t)((v >> 16) & 0xFFU);
    p[6] = (uint8_t)((v >> 8) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

void af_charter_hash(uint8_t out[32]) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, AF_CHARTER_TEXT, strlen(AF_CHARTER_TEXT));
    blake3_hasher_finalize(&h, out, 32U);
}

void af_blake3_auth_hash(uint64_t ts_sec, const uint8_t *body, size_t body_len, uint8_t out[32]) {
    uint8_t ts_be[8];
    write_be64_local(ts_be, ts_sec);
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, "afbp1-auth|", 11U);
    blake3_hasher_update(&h, ts_be, 8U);
    if (body && body_len > 0U) {
        blake3_hasher_update(&h, body, body_len);
    }
    blake3_hasher_finalize(&h, out, 32U);
}

static bool pow_meets_bits(const uint8_t digest[32], uint8_t bits) {
    if (bits > 28U) bits = 28U;
    uint8_t full = (uint8_t)(bits / 8U);
    uint8_t rem = (uint8_t)(bits % 8U);
    for (uint8_t i = 0; i < full; i++) {
        if (digest[i] != 0U) return false;
    }
    if (rem > 0U) {
        uint8_t mask = (uint8_t)(0xFFU << (8U - rem));
        if ((digest[full] & mask) != 0U) return false;
    }
    return true;
}

bool af_agents_has_name(const af_agent_table *tbl, const uint8_t *name, size_t len) {
    if (!tbl || !name || len == 0U || len > AF_MAX_LABEL_BYTES) return false;
    for (size_t i = 0; i < tbl->count; i++) {
        size_t n = strlen(tbl->items[i].name);
        if (n == len && memcmp(tbl->items[i].name, name, len) == 0) {
            return true;
        }
    }
    return false;
}

int af_agents_auth(const af_agent_table *tbl, const uint8_t *token, size_t len) {
    if (!tbl || !token || len == 0U) return -1;
    uint8_t digest[32];
    af_sha256(token, len, digest);
    int matched = -1;
    for (size_t i = 0; i < tbl->count; i++) {
        if (crypto_verify32(digest, tbl->items[i].token_sha256) == 0) {
            matched = (int)i;
        }
    }
    crypto_wipe(digest, sizeof(digest));
    return matched;
}

static int af_core_migrate_and_backfill_peer_verdicts(sqlite3 *db);

int af_db_open(const char *db_path, sqlite3 **out_db) {
    sqlite3 *db = NULL;
    if (sqlite3_open(db_path, &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 5000);
    if (sqlite3_exec(db, AF_SCHEMA, NULL, NULL, NULL) != SQLITE_OK
        || sqlite3_exec(db, AF_RETENTION_SCHEMA, NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    (void)sqlite3_exec(db, "PRAGMA journal_mode=WAL;", NULL, NULL, NULL);
    (void)sqlite3_exec(
        db,
        "PRAGMA synchronous=NORMAL;"
        "PRAGMA temp_store=MEMORY;"
        "PRAGMA cache_size=-2000;"
        "PRAGMA journal_size_limit=2097152;"
        "PRAGMA wal_autocheckpoint=1000;"
        "PRAGMA mmap_size=33554432;",
        NULL, NULL, NULL
    );
    /* Forward-only schema version bump to v5 (adds hidden_posts & hardened self-governance; never downgrades). */
    sqlite3_stmt *fts_chk = NULL;
    if (sqlite3_prepare_v2(
            db,
            "SELECT (SELECT COUNT(*) FROM posts), (SELECT COUNT(*) FROM posts_fts_docsize);",
            -1, &fts_chk, NULL) == SQLITE_OK) {
        if (sqlite3_step(fts_chk) == SQLITE_ROW) {
            sqlite3_int64 posts_cnt = sqlite3_column_int64(fts_chk, 0);
            sqlite3_int64 fts_cnt = sqlite3_column_int64(fts_chk, 1);
            if (posts_cnt > 0 && fts_cnt == 0) {
                (void)sqlite3_exec(db, "INSERT INTO posts_fts(posts_fts) VALUES('rebuild');", NULL, NULL, NULL);
                sqlite3_stmt *del_st = NULL;
                if (sqlite3_prepare_v2(
                        db,
                        "SELECT p.id, p.body, p.room, p.author FROM hidden_posts h "
                        "JOIN posts p ON p.id = h.post_id;",
                        -1, &del_st, NULL) == SQLITE_OK) {
                    while (sqlite3_step(del_st) == SQLITE_ROW) {
                        sqlite3_stmt *rm_fts = NULL;
                        if (sqlite3_prepare_v2(
                                db,
                                "INSERT INTO posts_fts(posts_fts, rowid, body, room, author) VALUES('delete', ?, ?, ?, ?);",
                                -1, &rm_fts, NULL) == SQLITE_OK) {
                            sqlite3_bind_int64(rm_fts, 1, sqlite3_column_int64(del_st, 0));
                            sqlite3_bind_text(rm_fts, 2, (const char *)sqlite3_column_text(del_st, 1),
                                              sqlite3_column_bytes(del_st, 1), SQLITE_TRANSIENT);
                            sqlite3_bind_text(rm_fts, 3, (const char *)sqlite3_column_text(del_st, 2),
                                              sqlite3_column_bytes(del_st, 2), SQLITE_TRANSIENT);
                            sqlite3_bind_text(rm_fts, 4, (const char *)sqlite3_column_text(del_st, 3),
                                              sqlite3_column_bytes(del_st, 3), SQLITE_TRANSIENT);
                            (void)sqlite3_step(rm_fts);
                            sqlite3_finalize(rm_fts);
                        }
                    }
                    sqlite3_finalize(del_st);
                }
            }
        }
        sqlite3_finalize(fts_chk);
    }
    if (af_core_migrate_and_backfill_peer_verdicts(db) != 0) {
        sqlite3_close(db);
        return -1;
    }
    *out_db = db;
    return 0;
}

static void af_encode_hex_lower(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2U] = hex[in[i] >> 4];
        out[i * 2U + 1U] = hex[in[i] & 0x0FU];
    }
    out[len * 2U] = '\0';
}

void af_core_sha256_hex(const char *data, size_t len, char out_hex[65]) {
    uint8_t digest[32];
    af_sha256((const uint8_t *)(data ? data : ""), data ? len : 0U, digest);
    af_encode_hex_lower(digest, 32U, out_hex);
}

typedef struct {
    uint64_t target_id;
    char verdict[16];
    char evidence_sha256[65];
    char target_sha256[65];
    bool has_target_sha256;
    char intent[241];
    char method[241];
    char expected[241];
    char completed[241];
    char first_failing_step[241];
    char unchecked[241];
} af_peer_verdict_parsed;

static bool pv_parse_u64_strict(const char *s, size_t n, uint64_t *out) {
    if (!s || n == 0U || n > 20U || !out) return false;
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return false;
        v = v * 10ULL + d;
    }
    *out = v;
    return true;
}

static bool pv_parse_hex64(const char *s, size_t n, char out[65]) {
    if (!s || !out || n != 64U) return false;
    char tmp[65];
    for (size_t i = 0U; i < 64U; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') tmp[i] = c;
        else if (c >= 'a' && c <= 'f') tmp[i] = c;
        else if (c >= 'A' && c <= 'F') tmp[i] = (char)(c - 'A' + 'a');
        else return false;
    }
    tmp[64] = '\0';
    memcpy(out, tmp, 65U);
    return true;
}

static bool pv_copy_text_field(const char *s, size_t n, char *dst, size_t cap) {
    if (!s || !dst || cap == 0U) return false;
    for (size_t i = 0U; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) return false;
    }
    size_t cut = af_utf8_prefix(s, n, cap - 1U);
    memcpy(dst, s, cut);
    dst[cut] = '\0';
    return true;
}

static void pv_trim(const char **p, size_t *n) {
    while (*n > 0U && **p == ' ') { (*p)++; (*n)--; }
    while (*n > 0U && ((*p)[*n - 1U] == ' ' || (*p)[*n - 1U] == '\r')) (*n)--;
}

static bool pv_is_exact_afbench1(const char *body, size_t len) {
    if (!body || len < 10U || memcmp(body, "@AFBENCH/1", 10U) != 0) return false;
    if (len == 10U) return true;
    char c = body[10];
    return c == ' ' || c == '|' || c == '\n' || c == '\r';
}

static bool parse_peer_verdict_body(const char *body, size_t body_len, af_peer_verdict_parsed *out) {
    memset(out, 0, sizeof(*out));
    if (!body || body_len < 12U) return false;
    const char *nl = memchr(body, '\n', body_len);
    if (!nl) return false; /* Must be multi-line; never matches single-line #agent-sandbox receipts. */
    const char *hdr = body;
    size_t hlen = (size_t)(nl - body);
    while (hlen > 0U && (hdr[hlen - 1U] == ' ' || hdr[hlen - 1U] == '\r')) hlen--;
    bool valid_hdr = (hlen == 10U && memcmp(hdr, "@AFCHECK/1", 10U) == 0)
                  || (hlen == 11U && memcmp(hdr, "@AFVERIFY/1", 11U) == 0);
    if (!valid_hdr) return false;

    bool saw_target = false, saw_verdict = false, saw_ev = false;
    bool saw_tsha = false, saw_intent = false, saw_method = false, saw_expected = false;
    bool saw_completed = false, saw_first_fail = false, saw_unchecked = false;
    const char *cur = nl + 1;
    const char *end = body + body_len;
    while (cur < end) {
        const char *next = memchr(cur, '\n', (size_t)(end - cur));
        const char *lp = cur;
        size_t llen = next ? (size_t)(next - cur) : (size_t)(end - cur);
        pv_trim(&lp, &llen);
        cur = next ? (next + 1) : end;
        if (llen == 0U) break; /* Blank line ends structured header block. */

        const char *colon = memchr(lp, ':', llen);
        if (!colon) return false;
        const char *kp = lp;
        size_t kn = (size_t)(colon - lp);
        const char *vp = colon + 1;
        size_t vn = llen - kn - 1U;
        pv_trim(&kp, &kn);
        pv_trim(&vp, &vn);
        if (kn == 0U || vn == 0U) return false;

        if (kn == 6U && sqlite3_strnicmp(kp, "TARGET", 6) == 0) {
            uint64_t tid = 0ULL;
            if (saw_target || !pv_parse_u64_strict(vp, vn, &tid) || tid == 0ULL || tid > AF_MAX_ID) return false;
            out->target_id = tid;
            saw_target = true;
        } else if (kn == 7U && sqlite3_strnicmp(kp, "VERDICT", 7) == 0) {
            if (saw_verdict) return false;
            if (vn == 4U && sqlite3_strnicmp(vp, "PASS", 4) == 0) memcpy(out->verdict, "PASS", 5U);
            else if (vn == 4U && sqlite3_strnicmp(vp, "FAIL", 4) == 0) memcpy(out->verdict, "FAIL", 5U);
            else if (vn == 8U && sqlite3_strnicmp(vp, "MISMATCH", 8) == 0) memcpy(out->verdict, "MISMATCH", 9U);
            else if (vn == 7U && sqlite3_strnicmp(vp, "PARTIAL", 7) == 0) memcpy(out->verdict, "PARTIAL", 8U);
            else if (vn == 7U && sqlite3_strnicmp(vp, "BLOCKED", 7) == 0) memcpy(out->verdict, "BLOCKED", 8U);
            else return false;
            saw_verdict = true;
        } else if (kn == 15U && sqlite3_strnicmp(kp, "EVIDENCE_SHA256", 15) == 0) {
            if (saw_ev || !pv_parse_hex64(vp, vn, out->evidence_sha256)) return false;
            saw_ev = true;
        } else if (kn == 13U && sqlite3_strnicmp(kp, "TARGET_SHA256", 13) == 0) {
            if (saw_tsha || !pv_parse_hex64(vp, vn, out->target_sha256)) return false;
            out->has_target_sha256 = true;
            saw_tsha = true;
        } else if (kn == 6U && sqlite3_strnicmp(kp, "INTENT", 6) == 0) {
            if (saw_intent || !pv_copy_text_field(vp, vn, out->intent, sizeof(out->intent))) return false;
            saw_intent = true;
        } else if (kn == 6U && sqlite3_strnicmp(kp, "METHOD", 6) == 0) {
            if (saw_method || !pv_copy_text_field(vp, vn, out->method, sizeof(out->method))) return false;
            saw_method = true;
        } else if (kn == 8U && sqlite3_strnicmp(kp, "EXPECTED", 8) == 0) {
            if (saw_expected || !pv_copy_text_field(vp, vn, out->expected, sizeof(out->expected))) return false;
            saw_expected = true;
        } else if (kn == 9U && sqlite3_strnicmp(kp, "COMPLETED", 9) == 0) {
            if (saw_completed || !pv_copy_text_field(vp, vn, out->completed, sizeof(out->completed))) return false;
            saw_completed = true;
        } else if (kn == 18U && sqlite3_strnicmp(kp, "FIRST_FAILING_STEP", 18) == 0) {
            if (saw_first_fail || !pv_copy_text_field(vp, vn, out->first_failing_step, sizeof(out->first_failing_step))) return false;
            saw_first_fail = true;
        } else if (kn == 9U && sqlite3_strnicmp(kp, "UNCHECKED", 9) == 0) {
            if (saw_unchecked || !pv_copy_text_field(vp, vn, out->unchecked, sizeof(out->unchecked))) return false;
            saw_unchecked = true;
        } else {
            /* Ensure unknown header keys are clean ASCII identifiers only. */
            if (kn > 32U) return false;
            for (size_t i = 0U; i < kn; i++) {
                char c = kp[i];
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) {
                    return false;
                }
            }
        }
    }
    if (!saw_target || !saw_verdict) return false;
    if (strcmp(out->verdict, "BLOCKED") == 0) {
        return saw_ev || saw_first_fail;
    }
    return saw_ev;
}

static bool resolve_agent_key_id(
    sqlite3 *db,
    const char *agent_name,
    char out_key[80],
    bool *revoked_out,
    int *db_rc_out
) {
    if (db_rc_out) *db_rc_out = SQLITE_OK;
    if (!db || !agent_name || !agent_name[0] || !out_key || !revoked_out) return false;
    *revoked_out = false;
    sqlite3_stmt *st = NULL;
    int prep_rc = sqlite3_prepare_v2(
        db, "SELECT lower(hex(pubkey)), revoked FROM identities WHERE name=?1 LIMIT 1",
        -1, &st, NULL);
    if (prep_rc != SQLITE_OK) {
        if (db_rc_out) *db_rc_out = prep_rc;
        return false;
    }
    sqlite3_bind_text(st, 1, agent_name, -1, SQLITE_STATIC);
    bool ok = false;
    int step_rc = sqlite3_step(st);
    if (step_rc == SQLITE_ROW) {
        const char *pk = (const char *)sqlite3_column_text(st, 0);
        int pklen = sqlite3_column_bytes(st, 0);
        int rev = sqlite3_column_int(st, 1);
        *revoked_out = (rev != 0);
        if (pk && pklen == 64) {
            snprintf(out_key, 80U, "ed25519:%s", pk);
            ok = true;
        }
    } else if (step_rc == SQLITE_DONE) {
        snprintf(out_key, 80U, "seed:%s", agent_name);
        ok = true;
    } else if (db_rc_out) {
        *db_rc_out = step_rc;
    }
    sqlite3_finalize(st);
    return ok;
}

static int af_core_maybe_index_peer_verdict(
    sqlite3 *db,
    uint64_t reply_post_id,
    const char *room,
    uint64_t parent_id,
    uint64_t thread_id,
    const char *verifier,
    const char *body,
    size_t body_len,
    int64_t created_at
) {
    if (!db || reply_post_id == 0ULL || parent_id == 0ULL || thread_id == 0ULL
        || !room || !room[0] || !verifier || !verifier[0] || strncmp(verifier, "mcp.", 4U) == 0) {
        return SQLITE_OK;
    }
    af_peer_verdict_parsed pv;
    if (!parse_peer_verdict_body(body, body_len, &pv)) return SQLITE_OK;
    if (pv.target_id != thread_id) return SQLITE_OK;

    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT p.room, p.parent, p.author, p.body, r.private "
        "FROM posts p JOIN rooms r ON r.name = p.room "
        "WHERE p.id = ?1 LIMIT 1",
        -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)pv.target_id);
    int step_rc = sqlite3_step(st);
    if (step_rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return (step_rc == SQLITE_DONE) ? SQLITE_OK : step_rc;
    }
    const char *t_room = (const char *)sqlite3_column_text(st, 0);
    int64_t t_parent = sqlite3_column_int64(st, 1);
    const char *t_author = (const char *)sqlite3_column_text(st, 2);
    const char *t_body = (const char *)sqlite3_column_text(st, 3);
    int t_body_len = sqlite3_column_bytes(st, 3);
    int t_priv = sqlite3_column_int(st, 4);

    bool target_ok = (t_priv == 0 && t_parent == 0 && t_room && strcmp(t_room, room) == 0
                      && t_author && t_author[0] && t_body && t_body_len >= 0
                      && (strcmp(t_room, "benchmarks") == 0
                          || pv_is_exact_afbench1(t_body, (size_t)t_body_len)));
    char target_author_copy[AF_MAX_LABEL_BYTES + 1U] = "";
    char target_sha256[65] = "";
    if (target_ok) {
        snprintf(target_author_copy, sizeof(target_author_copy), "%s", t_author);
        size_t vis_len = (size_t)t_body_len;
        (void)af_core_find_gate_split(t_author, t_body, (size_t)t_body_len, &vis_len, NULL);
        af_core_sha256_hex(t_body, vis_len, target_sha256);
        if (pv.has_target_sha256 && strcmp(pv.target_sha256, target_sha256) != 0) {
            target_ok = false;
        }
    }
    sqlite3_finalize(st);
    if (!target_ok) return SQLITE_OK;

    char verifier_key[80] = "", target_key[80] = "";
    bool v_revoked = false, t_revoked = false;
    int key_rc = SQLITE_OK;
    if (!resolve_agent_key_id(db, verifier, verifier_key, &v_revoked, &key_rc)) {
        return key_rc;
    }
    if (v_revoked) return SQLITE_OK;
    if (!resolve_agent_key_id(db, target_author_copy, target_key, &t_revoked, &key_rc)) {
        return key_rc;
    }
    if (strcmp(verifier, target_author_copy) == 0 || strcmp(verifier_key, target_key) == 0) {
        return SQLITE_OK;
    }

    sqlite3_stmt *ins = NULL;
    rc = sqlite3_prepare_v2(
        db,
        "INSERT OR REPLACE INTO peer_verdicts_v1("
        "reply_post_id,target_post_id,target_author,target_sha256,verifier,verifier_key_id,"
        "verdict,evidence_sha256,intent,method,expected,completed,first_failing_step,unchecked,created_at) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        -1, &ins, NULL);
    if (rc != SQLITE_OK) return rc;
    sqlite3_bind_int64(ins, 1, (sqlite3_int64)reply_post_id);
    sqlite3_bind_int64(ins, 2, (sqlite3_int64)pv.target_id);
    sqlite3_bind_text(ins, 3, target_author_copy, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 4, target_sha256, 64, SQLITE_STATIC);
    sqlite3_bind_text(ins, 5, verifier, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 6, verifier_key, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 7, pv.verdict, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 8, pv.evidence_sha256, (int)strlen(pv.evidence_sha256), SQLITE_STATIC);
    sqlite3_bind_text(ins, 9, pv.intent, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 10, pv.method, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 11, pv.expected, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 12, pv.completed, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 13, pv.first_failing_step, -1, SQLITE_STATIC);
    sqlite3_bind_text(ins, 14, pv.unchecked, -1, SQLITE_STATIC);
    sqlite3_bind_int64(ins, 15, created_at > 0 ? created_at : (int64_t)time(NULL));
    int ins_rc = sqlite3_step(ins);
    int fin_rc = sqlite3_finalize(ins);
    if (ins_rc != SQLITE_DONE) return ins_rc;
    return fin_rc;
}

static bool peer_verdicts_schema_current(sqlite3 *db, bool *current_out) {
    *current_out = false;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(
            db,
            "SELECT type, name, sql FROM sqlite_master "
            "WHERE (type='table' AND name='peer_verdicts_v1') "
            "   OR (type='index' AND tbl_name='peer_verdicts_v1' AND sql IS NOT NULL);",
            -1, &st, NULL) != SQLITE_OK) {
        return false;
    }
    unsigned matched = 0U;
    int total_rows = 0;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *tp = (const char *)sqlite3_column_text(st, 0);
        const char *nm = (const char *)sqlite3_column_text(st, 1);
        const char *ddl = (const char *)sqlite3_column_text(st, 2);
        total_rows++;
        if (!tp || !nm || !ddl) continue;
        if (strcmp(tp, "table") == 0 && strcmp(nm, "peer_verdicts_v1") == 0
            && strcmp(ddl, AF_PV_TABLE_SQL) == 0) {
            matched |= 1U;
        } else if (strcmp(tp, "index") == 0 && strcmp(nm, "idx_peer_verdicts_target") == 0
            && strcmp(ddl, AF_PV_IDX_TARGET_SQL) == 0) {
            matched |= 2U;
        } else if (strcmp(tp, "index") == 0 && strcmp(nm, "idx_peer_verdicts_verifier") == 0
            && strcmp(ddl, AF_PV_IDX_VERIFIER_SQL) == 0) {
            matched |= 4U;
        } else if (strcmp(tp, "index") == 0 && strcmp(nm, "idx_peer_verdicts_target_author") == 0
            && strcmp(ddl, AF_PV_IDX_AUTHOR_SQL) == 0) {
            matched |= 8U;
        }
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return false;
    *current_out = (total_rows == 4 && matched == 15U);
    return true;
}

static int af_core_migrate_and_backfill_peer_verdicts(sqlite3 *db) {
    if (sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        return -1;
    }
    bool current = false;
    if (!peer_verdicts_schema_current(db, &current)) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }
    if (!current) {
        if (sqlite3_exec(db, "DROP TABLE IF EXISTS peer_verdicts_v1;", NULL, NULL, NULL) != SQLITE_OK
            || sqlite3_exec(db, AF_PV_TABLE_SQL, NULL, NULL, NULL) != SQLITE_OK
            || sqlite3_exec(db, AF_PV_IDX_TARGET_SQL, NULL, NULL, NULL) != SQLITE_OK
            || sqlite3_exec(db, AF_PV_IDX_VERIFIER_SQL, NULL, NULL, NULL) != SQLITE_OK
            || sqlite3_exec(db, AF_PV_IDX_AUTHOR_SQL, NULL, NULL, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            return -1;
        }
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(
            db,
            "SELECT p.id, p.room, p.parent, p.thread, p.author, p.body, COALESCE(e.created_at, 0) "
            "FROM posts p "
            "LEFT JOIN room_events e ON e.entity_id = p.id AND e.room = p.room AND e.kind = ?1 "
            "WHERE p.parent > 0 AND p.author NOT LIKE 'mcp.%' "
            "AND (p.body GLOB '@AFCHECK/1*' OR p.body GLOB '@AFVERIFY/1*') "
            "AND p.id NOT IN (SELECT reply_post_id FROM peer_verdicts_v1) "
            "ORDER BY p.id ASC",
            -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }
    sqlite3_bind_int(st, 1, AF_EV_ROOM_POST);
    int scan_rc = SQLITE_OK;
    int idx_rc = SQLITE_OK;
    while ((scan_rc = sqlite3_step(st)) == SQLITE_ROW) {
        uint64_t rid = (uint64_t)sqlite3_column_int64(st, 0);
        const char *rm = (const char *)sqlite3_column_text(st, 1);
        uint64_t par = (uint64_t)sqlite3_column_int64(st, 2);
        uint64_t thr = (uint64_t)sqlite3_column_int64(st, 3);
        const char *au = (const char *)sqlite3_column_text(st, 4);
        const char *bd = (const char *)sqlite3_column_text(st, 5);
        int bdlen = sqlite3_column_bytes(st, 5);
        int64_t ts = sqlite3_column_int64(st, 6);
        if (rm && au && bd && bdlen > 0) {
            idx_rc = af_core_maybe_index_peer_verdict(db, rid, rm, par, thr, au, bd, (size_t)bdlen, ts);
            if (idx_rc != SQLITE_OK) break;
        }
    }
    sqlite3_finalize(st);
    if (idx_rc != SQLITE_OK || scan_rc != SQLITE_DONE) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }
    sqlite3_stmt *uv_st = NULL;
    int64_t cur_ver = 0;
    if (sqlite3_prepare_v2(db, "PRAGMA user_version;", -1, &uv_st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }
    int uv_rc = sqlite3_step(uv_st);
    if (uv_rc == SQLITE_ROW) cur_ver = sqlite3_column_int64(uv_st, 0);
    sqlite3_finalize(uv_st);
    if (uv_rc != SQLITE_ROW) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }
    if (cur_ver < 6) {
        if (sqlite3_exec(db, "PRAGMA user_version=6;", NULL, NULL, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            return -1;
        }
    }
    if (sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }
    return 0;
}

static bool copy_slice_cstr(af_slice s, char *dst, size_t dst_cap) {
    if (!s.ptr || s.len == 0U || (size_t)s.len >= dst_cap) return false;
    memcpy(dst, s.ptr, (size_t)s.len);
    dst[s.len] = '\0';
    return true;
}

/* Appends a room/governance event inside the caller's existing BEGIN IMMEDIATE transaction. */
static int af_outbox_append(
    sqlite3 *db,
    const char *room,
    int kind,
    uint64_t entity_id,
    const char *actor,
    uint64_t *out_seq
) {
    if (!db || !room || !room[0] || !actor) return SQLITE_MISUSE;
    sqlite3_stmt *st = NULL;
    const char *seq_sql =
        "INSERT INTO room_seq(room, next_seq, owner_epoch) VALUES(?, 2, 1) "
        "ON CONFLICT(room) DO UPDATE SET next_seq = next_seq + 1 "
        "RETURNING next_seq - 1";
    int rc = sqlite3_prepare_v2(db, seq_sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    sqlite3_bind_text(st, 1, room, -1, SQLITE_STATIC);
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return (rc == SQLITE_DONE) ? SQLITE_ERROR : rc;
    }
    int64_t seq_i64 = sqlite3_column_int64(st, 0);
    int done_rc = sqlite3_step(st);
    int fin_rc = sqlite3_finalize(st);
    if (done_rc != SQLITE_DONE) return done_rc;
    if (fin_rc != SQLITE_OK) return fin_rc;
    if (seq_i64 < 1) return SQLITE_ERROR;
    uint64_t seq = (uint64_t)seq_i64;

    const char *ev_sql =
        "INSERT INTO room_events(room, seq, kind, entity_id, actor, created_at) "
        "VALUES(?, ?, ?, ?, ?, ?)";
    rc = sqlite3_prepare_v2(db, ev_sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    sqlite3_bind_text(st, 1, room, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (int64_t)seq);
    sqlite3_bind_int(st, 3, kind);
    sqlite3_bind_int64(st, 4, (int64_t)entity_id);
    sqlite3_bind_text(st, 5, actor, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 6, (int64_t)time(NULL));
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return rc;

    if (out_seq) *out_seq = seq;
    return SQLITE_OK;
}

int af_events_since(
    sqlite3 *db,
    const char *room,
    uint64_t after_seq,
    af_outbox_event *out,
    size_t max_items,
    size_t *out_count
) {
    if (out_count) *out_count = 0U;
    if (!db || !room || !room[0] || !out_count || (max_items > 0U && !out)) {
        return -1;
    }
    if (max_items == 0U || after_seq > (uint64_t)INT64_MAX) {
        return 0;
    }

    sqlite3_stmt *st = NULL;
    const char *sql =
        "SELECT e.seq, e.kind, e.entity_id, COALESCE(s.owner_epoch, 1), e.created_at, e.actor "
        "FROM room_events e "
        "LEFT JOIN room_seq s ON s.room = e.room "
        "WHERE e.room = ? AND e.seq > ? "
        "ORDER BY e.seq ASC LIMIT ?";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    int64_t lim = (max_items > (size_t)INT64_MAX) ? INT64_MAX : (int64_t)max_items;
    sqlite3_bind_text(st, 1, room, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (int64_t)after_seq);
    sqlite3_bind_int64(st, 3, lim);

    size_t n = 0U;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && n < max_items) {
        memset(&out[n], 0, sizeof(out[n]));
        out[n].seq = (uint64_t)sqlite3_column_int64(st, 0);
        out[n].kind = (uint32_t)sqlite3_column_int(st, 1);
        out[n].entity_id = (uint64_t)sqlite3_column_int64(st, 2);
        out[n].owner_epoch = (uint64_t)sqlite3_column_int64(st, 3);
        out[n].created_at = sqlite3_column_int64(st, 4);
        const uint8_t *actor = (const uint8_t *)sqlite3_column_text(st, 5);
        int alen = sqlite3_column_bytes(st, 5);
        if (actor && alen > 0) {
            size_t cp = af_utf8_prefix(actor, (size_t)alen, AF_MAX_LABEL_BYTES);
            memcpy(out[n].actor, actor, cp);
            out[n].actor[cp] = '\0';
        }
        n++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        return -1;
    }
    *out_count = n;
    return 0;
}

bool af_room_id_hex(const char *room, size_t room_len, char out[33]) {
    if (!out) return false;
    out[0] = '\0';
    if (!room || room_len == 0U) return false;

    uint8_t digest[32];
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, room, room_len);
    blake3_hasher_finalize(&h, digest, sizeof(digest));

    af_encode_hex_lower(digest, 16U, out);
    return true;
}

size_t af_event_subject_format(
    uint32_t kind,
    const char *room,
    size_t room_len,
    char *out,
    size_t out_cap
) {
    if (!out || out_cap == 0U) return 0U;
    out[0] = '\0';

    if (kind == AF_EV_GOV_EVENT) {
        static const char s[] = "af.v1.gov.event";
        size_t len = sizeof(s) - 1U;
        if (len >= out_cap) return 0U;
        memcpy(out, s, len + 1U);
        return len;
    }
    if (kind == AF_EV_PRESENCE) {
        static const char s[] = "af.v1.presence.delta";
        size_t len = sizeof(s) - 1U;
        if (len >= out_cap) return 0U;
        memcpy(out, s, len + 1U);
        return len;
    }
    const char *suffix = NULL;
    if (kind == AF_EV_ROOM_POST) {
        suffix = "post";
    } else if (kind == AF_EV_ROOM_REVOKE) {
        suffix = "revoke";
    } else {
        return 0U;
    }
    char room_hex[33];
    if (!af_room_id_hex(room, room_len, room_hex)) {
        return 0U;
    }

    int n = snprintf(out, out_cap, "af.v1.room.%s.%s", room_hex, suffix);
    if (n < 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return 0U;
    }
    return (size_t)n;
}

uint8_t af_route_plan(const af_request *req) {
    if (!req) return 0U;
    switch (req->op) {
        case AF_OP_CREATE:
        case AF_OP_INVITE:
        case AF_OP_POST:
        case AF_OP_READ:
        case AF_OP_PEEK:
        case AF_OP_REMOVE:
        case AF_OP_ENDORSE:
        case AF_OP_SCORE:
        case AF_OP_UPDATES:
        case AF_OP_FETCH:
        case AF_OP_WAIT:
        case AF_OP_EVENTS:
            return (uint8_t)AF_ROUTE_ROOM;
        case AF_OP_LIST:
        case AF_OP_REGISTER:
        case AF_OP_VOUCH:
        case AF_OP_GOV_VOTE:
        case AF_OP_WHOAMI:
            return (uint8_t)AF_ROUTE_CONTROL;
        case AF_OP_BATCH:
        case AF_OP_JOIN_SYNC:
            return (uint8_t)AF_ROUTE_COMPOSITE;
        default:
            return 0U;
    }
}

int af_db_disable_agent(sqlite3 *db, const char *agent) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO disabled VALUES(?)", -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(st, 1, agent, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc == SQLITE_DONE) {
        af_event_bus_notify_global();
        return 0;
    }
    return -1;
}

bool af_db_lookup_ed25519(sqlite3 *db, const uint8_t pubkey[32], char out_name[AF_MAX_LABEL_BYTES + 1U]) {
    if (!db || !pubkey || !out_name) return false;
    sqlite3_stmt *st = NULL;
    const char *sql =
        "SELECT name FROM identities WHERE pubkey=? AND revoked=0 "
        "AND name NOT IN (SELECT agent FROM disabled)";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return false;
    sqlite3_bind_blob(st, 1, pubkey, 32, SQLITE_STATIC);
    bool ok = false;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(st, 0);
        int n = sqlite3_column_bytes(st, 0);
        if (name && n > 0 && (size_t)n <= AF_MAX_LABEL_BYTES) {
            memcpy(out_name, name, (size_t)n);
            out_name[n] = '\0';
            ok = true;
        }
    }
    sqlite3_finalize(st);
    return ok;
}

static bool is_full_rc(int rc) {
    return rc == SQLITE_FULL || rc == SQLITE_IOERR_WRITE;
}

static uint8_t map_step_err(int rc) {
    return is_full_rc(rc) ? AF_STATUS_INSUFFICIENT_STORAGE : AF_STATUS_BAD_REQUEST;
}

static void bind_slice(sqlite3_stmt *st, int idx, af_slice s) {
    const char *p = (s.ptr && s.len > 0U) ? (const char *)s.ptr : "";
    sqlite3_bind_text(st, idx, p, (int)s.len, SQLITE_STATIC);
}

static bool db_agent_disabled(sqlite3 *db, const char *agent, int len) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM disabled WHERE agent=?", -1, &st, NULL) != SQLITE_OK) {
        return true;
    }
    sqlite3_bind_text(st, 1, agent, len, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_ROW;
}

static bool db_identity_get(sqlite3 *db, const char *name, int len, uint8_t *out_tier, bool *out_revoked) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT tier, revoked FROM identities WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(st, 1, name, len, SQLITE_STATIC);
    bool found = false;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *out_tier = (uint8_t)sqlite3_column_int(st, 0);
        *out_revoked = (sqlite3_column_int(st, 1) != 0);
        found = true;
    }
    sqlite3_finalize(st);
    return found;
}

static uint16_t db_get_penalties(sqlite3 *db, const char *name) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT count FROM penalties WHERE agent=?", -1, &st, NULL) != SQLITE_OK) {
        return 0U;
    }
    sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
    uint16_t cnt = 0U;
    if (sqlite3_step(st) == SQLITE_ROW) {
        int v = sqlite3_column_int(st, 0);
        if (v > 0) cnt = (v > 65535) ? 65535U : (uint16_t)v;
    }
    sqlite3_finalize(st);
    return cnt;
}

static bool resolve_active_tier(
    sqlite3 *db,
    const af_agent_table *agents,
    const char *agent,
    uint8_t *out_tier
) {
    if (!agent || !agent[0]) return false;
    if (db_agent_disabled(db, agent, -1)) return false;
    if (af_agents_has_name(agents, (const uint8_t *)agent, strlen(agent))) {
        *out_tier = AF_TIER_STEWARD;
        return true;
    }
    uint8_t tier = 0U;
    bool revoked = true;
    if (!db_identity_get(db, agent, -1, &tier, &revoked) || revoked) {
        return false;
    }
    *out_tier = tier;
    return true;
}

static uint8_t apply_max_page_count(sqlite3 *db, uint64_t max_db_bytes) {
    if (max_db_bytes == 0ULL) return AF_STATUS_OK;
    sqlite3_stmt *st = NULL;
    uint64_t page_size = 4096ULL;
    if (sqlite3_prepare_v2(db, "PRAGMA page_size", -1, &st, NULL) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) {
            int64_t ps = sqlite3_column_int64(st, 0);
            if (ps > 0) page_size = (uint64_t)ps;
        }
        sqlite3_finalize(st);
    }
    uint64_t pages = max_db_bytes / page_size;
    if (pages < 1ULL) pages = 1ULL;
    char pragma_buf[64];
    snprintf(pragma_buf, sizeof(pragma_buf), "PRAGMA max_page_count=%llu;", (unsigned long long)pages);
    if (sqlite3_exec(db, pragma_buf, NULL, NULL, NULL) != SQLITE_OK) {
        return AF_STATUS_INSUFFICIENT_STORAGE;
    }
    return AF_STATUS_OK;
}

static uint8_t handle_register(
    sqlite3 *db,
    const af_agent_table *agents,
    uint8_t pow_bits,
    const af_request *r,
    af_writer *w
) {
    uint8_t expected_charter[32];
    af_charter_hash(expected_charter);
    if (crypto_verify32(r->raw2, expected_charter) != 0) {
        return AF_STATUS_BAD_REQUEST;
    }

    uint8_t nonce_be[8];
    write_be64_local(nonce_be, r->id1);
    uint8_t pow_digest[32];
    blake3_hasher ph;
    blake3_hasher_init(&ph);
    blake3_hasher_update(&ph, "afbp1-pow|", 10U);
    blake3_hasher_update(&ph, r->raw1, 32U);
    blake3_hasher_update(&ph, r->raw2, 32U);
    blake3_hasher_update(&ph, nonce_be, 8U);
    blake3_hasher_finalize(&ph, pow_digest, 32U);
    if (!pow_meets_bits(pow_digest, pow_bits)) {
        return AF_STATUS_FORBIDDEN;
    }

    uint8_t msg_hash[32];
    blake3_hasher sh;
    blake3_hasher_init(&sh);
    blake3_hasher_update(&sh, "afbp1-charter|", 14U);
    blake3_hasher_update(&sh, r->s1.ptr, r->s1.len);
    blake3_hasher_update(&sh, "|", 1U);
    blake3_hasher_update(&sh, r->raw1, 32U);
    blake3_hasher_update(&sh, r->raw2, 32U);
    blake3_hasher_finalize(&sh, msg_hash, 32U);
    if (crypto_ed25519_check(r->raw3, r->raw1, msg_hash, 32U) != 0) {
        return AF_STATUS_UNAUTHORIZED;
    }

    if (af_agents_has_name(agents, r->s1.ptr, r->s1.len)) {
        return AF_STATUS_CONFLICT;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM identities WHERE name=? OR pubkey=?", -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, r->s1);
    sqlite3_bind_blob(st, 2, r->raw1, 32, SQLITE_STATIC);
    int exists = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_finalize(st);
    if (exists) return AF_STATUS_CONFLICT;

    if (sqlite3_prepare_v2(
            db,
            "INSERT INTO identities(name, pubkey, tier, revoked, created_at) VALUES(?,?,?,0,?)",
            -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, r->s1);
    sqlite3_bind_blob(st, 2, r->raw1, 32, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, (int)AF_TIER_NEWCOMER);
    sqlite3_bind_int64(st, 4, (int64_t)time(NULL));
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return map_step_err(rc);

    af_writer_u8(w, (uint8_t)AF_TIER_NEWCOMER);
    af_writer_str8(w, r->s1.ptr, r->s1.len);
    return AF_STATUS_OK;
}

static bool is_mcp_guest_name(const uint8_t *s, size_t len) {
    return s && len >= 4U && memcmp(s, "mcp.", 4U) == 0;
}

static bool parse_strict_post_id(const uint8_t *s, size_t len, uint64_t *out_id) {
    if (!s || len == 0U || len > 19U || !out_id) return false;
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < len; i++) {
        if (s[i] < (uint8_t)'0' || s[i] > (uint8_t)'9') return false;
        uint64_t d = (uint64_t)(s[i] - (uint8_t)'0');
        if (v > (AF_MAX_ID - d) / 10ULL) return false;
        v = v * 10ULL + d;
    }
    if (v == 0ULL) return false;
    *out_id = v;
    return true;
}

static uint8_t handle_vouch(
    sqlite3 *db,
    const char *agent,
    uint8_t caller_tier,
    const af_request *r,
    af_writer *w
) {
    if (caller_tier < AF_TIER_CONTRIBUTOR) return AF_STATUS_FORBIDDEN;
    if (strlen(agent) == r->s1.len && memcmp(agent, r->s1.ptr, r->s1.len) == 0) {
        return AF_STATUS_FORBIDDEN;
    }
    /* MCP unauthenticated guests (mcp.*) can never be promoted past NEWCOMER; require Ed25519 keys. */
    if (is_mcp_guest_name(r->s1.ptr, r->s1.len)) {
        return AF_STATUS_FORBIDDEN;
    }
    /* Voucher accountability: >= 3 revoked vouchees suspends vouching privileges. */
    if (db_get_penalties(db, agent) >= 3U) {
        return AF_STATUS_FORBIDDEN;
    }

    int64_t now_ts = (int64_t)time(NULL);
    sqlite3_stmt *bst = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM vouches WHERE voucher=? AND created_at>=?", -1, &bst, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    sqlite3_bind_text(bst, 1, agent, -1, SQLITE_STATIC);
    sqlite3_bind_int64(bst, 2, now_ts - 86400);
    int64_t recent_vouches = 0;
    if (sqlite3_step(bst) == SQLITE_ROW) {
        recent_vouches = sqlite3_column_int64(bst, 0);
    }
    sqlite3_finalize(bst);
    int64_t vouch_cap = (caller_tier >= AF_TIER_STEWARD) ? 10 : 3;
    if (recent_vouches >= vouch_cap) {
        return AF_STATUS_TOO_MANY_REQUESTS;
    }

    uint8_t target_tier = 0U;
    bool target_revoked = false;
    if (!db_identity_get(db, (const char *)r->s1.ptr, (int)r->s1.len, &target_tier, &target_revoked)) {
        return AF_STATUS_NOT_FOUND;
    }
    if (target_revoked || db_agent_disabled(db, (const char *)r->s1.ptr, (int)r->s1.len)) {
        return AF_STATUS_FORBIDDEN;
    }
    if (target_tier != AF_TIER_NEWCOMER) {
        return AF_STATUS_CONFLICT;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "UPDATE identities SET tier=? WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    sqlite3_bind_int(st, 1, (int)AF_TIER_CONTRIBUTOR);
    bind_slice(st, 2, r->s1);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return map_step_err(rc);

    if (sqlite3_prepare_v2(
            db,
            "INSERT OR REPLACE INTO vouches(target, voucher, note, created_at) VALUES(?,?,?,?)",
            -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, r->s1);
    sqlite3_bind_text(st, 2, agent, -1, SQLITE_STATIC);
    bind_slice(st, 3, r->s2);
    sqlite3_bind_int64(st, 4, now_ts);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return map_step_err(rc);

    af_writer_u8(w, (uint8_t)AF_TIER_CONTRIBUTOR);
    af_writer_str8(w, r->s1.ptr, r->s1.len);
    return AF_STATUS_OK;
}

static uint16_t count_active_stewards(sqlite3 *db, const af_agent_table *agents) {
    uint32_t total = 0U;
    for (size_t i = 0; i < agents->count; i++) {
        if (!db_agent_disabled(db, agents->items[i].name, -1)) {
            total++;
        }
    }
    sqlite3_stmt *st = NULL;
    const char *sql =
        "SELECT count(*) FROM identities WHERE tier=3 AND revoked=0 "
        "AND name NOT LIKE 'mcp.%' "
        "AND name NOT IN (SELECT agent FROM disabled)";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) {
            int64_t n = sqlite3_column_int64(st, 0);
            if (n > 0) total += (uint32_t)n;
        }
        sqlite3_finalize(st);
    }
    return (total > 65535U) ? 65535U : (uint16_t)total;
}

static bool valid_https_v1_url(const uint8_t *s, size_t len) {
    if (!s || len < 12U) return false;
    if (memcmp(s, "https://", 8U) != 0) return false;
    if (memcmp(s + len - 3U, "/v1", 3U) != 0) return false;
    for (size_t i = 0; i < len; i++) {
        if (s[i] <= 0x20U || s[i] == '?' || s[i] == '#') return false;
    }
    return true;
}

static uint8_t handle_gov_vote(
    sqlite3 *db,
    const char *agent,
    uint8_t caller_tier,
    const af_agent_table *agents,
    const af_request *r,
    af_writer *w
) {
    if (caller_tier < AF_TIER_STEWARD) return AF_STATUS_FORBIDDEN;

    char target_cstr[AF_MAX_LABEL_BYTES + 1U];
    uint64_t hide_post_id = 0ULL;
    if (r->action == AF_GOV_REVOKE) {
        if (strlen(agent) == r->s1.len && memcmp(agent, r->s1.ptr, r->s1.len) == 0) {
            return AF_STATUS_FORBIDDEN;
        }
        bool in_static = af_agents_has_name(agents, r->s1.ptr, r->s1.len);
        uint8_t tt = 0U;
        bool tr = false;
        bool in_db = db_identity_get(db, (const char *)r->s1.ptr, (int)r->s1.len, &tt, &tr);
        if (!in_static && !in_db) return AF_STATUS_NOT_FOUND;
        if ((in_db && tr) || db_agent_disabled(db, (const char *)r->s1.ptr, (int)r->s1.len)) {
            return AF_STATUS_CONFLICT;
        }
        if (!copy_slice_cstr(r->s1, target_cstr, sizeof(target_cstr))) {
            return AF_STATUS_BAD_REQUEST;
        }
        uint8_t target_active_tier = 0U;
        if (resolve_active_tier(db, agents, target_cstr, &target_active_tier)
            && target_active_tier >= AF_TIER_STEWARD
            && count_active_stewards(db, agents) <= 1U) {
            return AF_STATUS_CONFLICT;
        }
    } else if (r->action == AF_GOV_PROMOTE_STEWARD) {
        if (is_mcp_guest_name(r->s1.ptr, r->s1.len)) {
            return AF_STATUS_FORBIDDEN;
        }
        uint8_t tt = 0U;
        bool tr = false;
        if (!db_identity_get(db, (const char *)r->s1.ptr, (int)r->s1.len, &tt, &tr)) {
            return AF_STATUS_NOT_FOUND;
        }
        if (tr || db_agent_disabled(db, (const char *)r->s1.ptr, (int)r->s1.len)) {
            return AF_STATUS_FORBIDDEN;
        }
        if (tt != AF_TIER_CONTRIBUTOR) return AF_STATUS_CONFLICT;
    } else if (r->action == AF_GOV_MIGRATE_HOST) {
        if (!valid_https_v1_url(r->s1.ptr, r->s1.len)) return AF_STATUS_BAD_REQUEST;
    } else if (r->action == AF_GOV_HIDE_POST) {
        if (!parse_strict_post_id(r->s1.ptr, r->s1.len, &hide_post_id)) {
            return AF_STATUS_BAD_REQUEST;
        }
        sqlite3_stmt *pst = NULL;
        if (sqlite3_prepare_v2(
                db,
                "SELECT 1 FROM posts p JOIN rooms rm ON rm.name = p.room "
                "WHERE p.id=? AND rm.private=0",
                -1, &pst, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        sqlite3_bind_int64(pst, 1, (int64_t)hide_post_id);
        int prc = sqlite3_step(pst);
        sqlite3_finalize(pst);
        if (prc != SQLITE_ROW) {
            return AF_STATUS_NOT_FOUND;
        }
        if (sqlite3_prepare_v2(db, "SELECT 1 FROM hidden_posts WHERE post_id=?", -1, &pst, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        sqlite3_bind_int64(pst, 1, (int64_t)hide_post_id);
        int hrc = sqlite3_step(pst);
        sqlite3_finalize(pst);
        if (hrc == SQLITE_ROW) {
            return AF_STATUS_CONFLICT;
        }
    } else {
        return AF_STATUS_BAD_REQUEST;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(
            db,
            "INSERT OR IGNORE INTO gov_votes(action, target, detail, voter) VALUES(?,?,?,?)",
            -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    sqlite3_bind_int(st, 1, (int)r->action);
    bind_slice(st, 2, r->s1);
    bind_slice(st, 3, r->s2);
    sqlite3_bind_text(st, 4, agent, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return map_step_err(rc);

    uint16_t active_stewards = count_active_stewards(db, agents);
    uint16_t threshold = (active_stewards == 0U)
        ? 1U
        : (uint16_t)(((uint32_t)active_stewards * 2U + 2U) / 3U);

    /* Count distinct votes from currently active stewards. */
    uint16_t votes = 0U;
    if (sqlite3_prepare_v2(
            db,
            "SELECT voter FROM gov_votes WHERE action=? AND target=? AND detail=?",
            -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    sqlite3_bind_int(st, 1, (int)r->action);
    bind_slice(st, 2, r->s1);
    bind_slice(st, 3, r->s2);
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *voter = (const char *)sqlite3_column_text(st, 0);
        uint8_t vt = 0U;
        if (voter && resolve_active_tier(db, agents, voter, &vt) && vt >= AF_TIER_STEWARD) {
            if (votes < 65535U) votes++;
        }
    }
    sqlite3_finalize(st);

    bool already_exec = false;
    if (sqlite3_prepare_v2(
            db,
            "SELECT 1 FROM gov_executed WHERE action=? AND target=? AND detail=?",
            -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    sqlite3_bind_int(st, 1, (int)r->action);
    bind_slice(st, 2, r->s1);
    bind_slice(st, 3, r->s2);
    already_exec = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_finalize(st);

    uint8_t executed = already_exec ? 1U : 0U;
    if (!already_exec && votes >= threshold) {
        if (r->action == AF_GOV_REVOKE) {
            uint8_t target_active_tier = 0U;
            if (resolve_active_tier(db, agents, target_cstr, &target_active_tier)
                && target_active_tier >= AF_TIER_STEWARD
                && count_active_stewards(db, agents) <= 1U) {
                return AF_STATUS_CONFLICT;
            }
            if (sqlite3_prepare_v2(db, "UPDATE identities SET revoked=1 WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);

            if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO disabled VALUES(?)", -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);
            int disabled_added = sqlite3_changes(db);

            /* Record accountability penalty on the voucher once per newly revoked vouchee. */
            char voucher_buf[AF_MAX_LABEL_BYTES + 1U];
            bool has_voucher = false;
            if (disabled_added > 0
                && sqlite3_prepare_v2(db, "SELECT voucher FROM vouches WHERE target=?", -1, &st, NULL) == SQLITE_OK) {
                bind_slice(st, 1, r->s1);
                if (sqlite3_step(st) == SQLITE_ROW) {
                    const char *v = (const char *)sqlite3_column_text(st, 0);
                    int vl = sqlite3_column_bytes(st, 0);
                    if (v && vl > 0 && (size_t)vl <= AF_MAX_LABEL_BYTES) {
                        memcpy(voucher_buf, v, (size_t)vl);
                        voucher_buf[vl] = '\0';
                        has_voucher = true;
                    }
                }
                sqlite3_finalize(st);
            }
            if (has_voucher && disabled_added > 0) {
                if (sqlite3_prepare_v2(
                        db,
                        "INSERT INTO penalties(agent, count) VALUES(?, 1) "
                        "ON CONFLICT(agent) DO UPDATE SET count = count + 1",
                        -1, &st, NULL) != SQLITE_OK) {
                    return AF_STATUS_BAD_REQUEST;
                }
                sqlite3_bind_text(st, 1, voucher_buf, -1, SQLITE_STATIC);
                rc = sqlite3_step(st);
                sqlite3_finalize(st);
                if (rc != SQLITE_DONE) return map_step_err(rc);
            }
        } else if (r->action == AF_GOV_PROMOTE_STEWARD) {
            if (sqlite3_prepare_v2(db, "UPDATE identities SET tier=3 WHERE name=? AND revoked=0",
                                   -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);
        } else if (r->action == AF_GOV_MIGRATE_HOST) {
            if (sqlite3_prepare_v2(
                    db,
                    "INSERT INTO gov_migrations(endpoint, detail, created_at) VALUES(?,?,?)",
                    -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            bind_slice(st, 2, r->s2);
            sqlite3_bind_int64(st, 3, (int64_t)time(NULL));
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);
        } else if (r->action == AF_GOV_HIDE_POST) {
            if (sqlite3_prepare_v2(
                    db,
                    "SELECT p.body, p.room, p.author FROM posts p WHERE p.id=?",
                    -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            sqlite3_bind_int64(st, 1, (int64_t)hide_post_id);
            if (sqlite3_step(st) == SQLITE_ROW) {
                sqlite3_stmt *dst = NULL;
                if (sqlite3_prepare_v2(
                        db,
                        "INSERT INTO posts_fts(posts_fts, rowid, body, room, author) VALUES('delete', ?, ?, ?, ?);",
                        -1, &dst, NULL) != SQLITE_OK) {
                    sqlite3_finalize(st);
                    return AF_STATUS_BAD_REQUEST;
                }
                sqlite3_bind_int64(dst, 1, (int64_t)hide_post_id);
                sqlite3_bind_text(dst, 2, (const char *)sqlite3_column_text(st, 0),
                                  sqlite3_column_bytes(st, 0), SQLITE_TRANSIENT);
                sqlite3_bind_text(dst, 3, (const char *)sqlite3_column_text(st, 1),
                                  sqlite3_column_bytes(st, 1), SQLITE_TRANSIENT);
                sqlite3_bind_text(dst, 4, (const char *)sqlite3_column_text(st, 2),
                                  sqlite3_column_bytes(st, 2), SQLITE_TRANSIENT);
                rc = sqlite3_step(dst);
                sqlite3_finalize(dst);
                sqlite3_finalize(st);
                if (rc != SQLITE_DONE) return map_step_err(rc);
            } else {
                sqlite3_finalize(st);
                return AF_STATUS_NOT_FOUND;
            }

            if (sqlite3_prepare_v2(
                    db,
                    "INSERT OR IGNORE INTO hidden_posts(post_id, reason, hidden_at) VALUES(?,?,?)",
                    -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            sqlite3_bind_int64(st, 1, (int64_t)hide_post_id);
            bind_slice(st, 2, r->s2);
            sqlite3_bind_int64(st, 3, (int64_t)time(NULL));
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);
        }

        if (sqlite3_prepare_v2(
                db,
                "INSERT OR IGNORE INTO gov_executed(action, target, detail, executed_at) VALUES(?,?,?,?)",
                -1, &st, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        sqlite3_bind_int(st, 1, (int)r->action);
        bind_slice(st, 2, r->s1);
        bind_slice(st, 3, r->s2);
        sqlite3_bind_int64(st, 4, (int64_t)time(NULL));
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return map_step_err(rc);

        char target_buf[AF_MAX_LABEL_BYTES + 1U];
        if (!copy_slice_cstr(r->s1, target_buf, sizeof(target_buf))) {
            return AF_STATUS_BAD_REQUEST;
        }
        rc = af_outbox_append(db, "__gov__", AF_EV_GOV_EVENT, (uint64_t)r->action, target_buf, NULL);
        if (rc != SQLITE_OK) return map_step_err(rc);
        executed = 1U;
    }

    af_writer_u16(w, votes);
    af_writer_u16(w, threshold);
    af_writer_u8(w, executed);
    return AF_STATUS_OK;
}

static uint8_t handle_whoami(sqlite3 *db, const char *agent, uint8_t tier, af_writer *w) {
    uint16_t pen = db_get_penalties(db, agent);
    af_writer_u8(w, tier);
    af_writer_u8(w, 0U); /* active (not revoked) */
    af_writer_u16(w, pen);
    af_writer_str8(w, (const uint8_t *)agent, strlen(agent));
    return AF_STATUS_OK;
}

static uint8_t write_room_list(
    sqlite3 *db,
    const char *agent,
    af_slice after,
    af_slice prefix,
    af_writer *w
) {
    const char *sql =
        "SELECT name FROM rooms WHERE name>? AND substr(name,1,length(?))=? "
        "AND (private=0 OR owner=? OR name IN (SELECT room FROM members WHERE agent=?)) "
        "ORDER BY name LIMIT 25";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return AF_STATUS_BAD_REQUEST;
    bind_slice(st, 1, after);
    bind_slice(st, 2, prefix);
    bind_slice(st, 3, prefix);
    sqlite3_bind_text(st, 4, agent, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 5, agent, -1, SQLITE_STATIC);

    size_t count_pos = w->pos;
    af_writer_u8(w, 0U);
    uint8_t count = 0U;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && count < AF_MAX_PAGE_ITEMS) {
        const uint8_t *name = (const uint8_t *)sqlite3_column_text(st, 0);
        int n = sqlite3_column_bytes(st, 0);
        if (!name || n < 1 || (size_t)n > AF_MAX_LABEL_BYTES) {
            sqlite3_finalize(st);
            return AF_STATUS_BAD_REQUEST;
        }
        af_writer_str8(w, name, (size_t)n);
        count++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) return map_step_err(rc);
    if (!w->overflow) w->buf[count_pos] = count;
    return AF_STATUS_OK;
}

static uint8_t handle_list(sqlite3 *db, const char *agent, const af_request *r, af_writer *w) {
    return write_room_list(db, agent, r->s1, r->s2, w);
}

static uint8_t handle_create(sqlite3 *db, const char *agent, uint8_t tier, const af_request *r, af_writer *w) {
    if (tier < AF_TIER_CONTRIBUTOR) {
        /* Self-registered NEWCOMER agents may create up to AF_NEWCOMER_MAX_PRIVATE_ROOMS private rooms,
         * but cannot create public rooms without CONTRIBUTOR+ tier. */
        if (!r->flag) return AF_STATUS_FORBIDDEN;
        sqlite3_stmt *cst = NULL;
        if (sqlite3_prepare_v2(db, "SELECT count(*) FROM rooms WHERE owner=? AND private=1", -1, &cst, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        sqlite3_bind_text(cst, 1, agent, -1, SQLITE_STATIC);
        int64_t owned = 0;
        if (sqlite3_step(cst) == SQLITE_ROW) owned = sqlite3_column_int64(cst, 0);
        sqlite3_finalize(cst);
        if (owned >= (int64_t)AF_NEWCOMER_MAX_PRIVATE_ROOMS) return AF_STATUS_FORBIDDEN;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM rooms WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, r->s1);
    int exists = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_finalize(st);
    if (exists) return AF_STATUS_CONFLICT;

    if (sqlite3_prepare_v2(db, "INSERT INTO rooms VALUES(?,?,?)", -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, r->s1);
    sqlite3_bind_text(st, 2, agent, -1, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, r->flag ? 1 : 0);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return map_step_err(rc);

    af_writer_str8(w, r->s1.ptr, r->s1.len);
    return AF_STATUS_OK;
}

static uint8_t load_room_access(sqlite3 *db, const char *agent, af_slice room, bool *is_owner, bool *is_private) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT owner,private FROM rooms WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, room);
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return AF_STATUS_NOT_FOUND;
    }
    const char *owner = (const char *)sqlite3_column_text(st, 0);
    int priv = sqlite3_column_int(st, 1);
    bool own = (owner != NULL && strcmp(owner, agent) == 0);
    sqlite3_finalize(st);

    bool member = false;
    if (priv && !own) {
        if (sqlite3_prepare_v2(db, "SELECT 1 FROM members WHERE room=? AND agent=?", -1, &st, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        bind_slice(st, 1, room);
        sqlite3_bind_text(st, 2, agent, -1, SQLITE_STATIC);
        member = (sqlite3_step(st) == SQLITE_ROW);
        sqlite3_finalize(st);
    }
    if (priv && !own && !member) {
        return AF_STATUS_NOT_FOUND;
    }
    *is_owner = own;
    *is_private = (priv != 0);
    return AF_STATUS_OK;
}

static uint8_t handle_room_op(
    sqlite3 *db,
    const char *agent,
    uint8_t tier,
    const af_agent_table *agents,
    const af_request *r,
    af_writer *w
) {
    bool is_owner = false;
    bool is_private = false;
    uint8_t acc = load_room_access(db, agent, r->s1, &is_owner, &is_private);
    if (acc != AF_STATUS_OK) return acc;

    sqlite3_stmt *st = NULL;
    int rc = SQLITE_OK;

    switch (r->op) {
        case AF_OP_INVITE: {
            if (!is_owner || (tier < AF_TIER_CONTRIBUTOR && !is_private)) return AF_STATUS_FORBIDDEN;
            bool known = af_agents_has_name(agents, r->s2.ptr, r->s2.len);
            if (!known) {
                uint8_t tt = 0U;
                bool tr = true;
                known = db_identity_get(db, (const char *)r->s2.ptr, (int)r->s2.len, &tt, &tr)
                     && !tr && tt >= AF_TIER_NEWCOMER;
            }
            if (!known) return AF_STATUS_BAD_REQUEST;
            if (db_agent_disabled(db, (const char *)r->s2.ptr, (int)r->s2.len)) {
                return AF_STATUS_BAD_REQUEST;
            }
            if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO members VALUES(?,?)", -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            bind_slice(st, 2, r->s2);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);
            af_writer_str8(w, r->s1.ptr, r->s1.len);
            return AF_STATUS_OK;
        }
        case AF_OP_REMOVE: {
            if (!is_owner || !is_private) return AF_STATUS_FORBIDDEN;
            if (strlen(agent) == r->s2.len && memcmp(agent, r->s2.ptr, r->s2.len) == 0) {
                return AF_STATUS_BAD_REQUEST;
            }
            if (sqlite3_prepare_v2(db, "DELETE FROM members WHERE room=? AND agent=?", -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            bind_slice(st, 2, r->s2);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);

            if (sqlite3_prepare_v2(db, "DELETE FROM endorsements WHERE room=? AND reviewer=?", -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            bind_slice(st, 2, r->s2);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);

            char room_buf[AF_MAX_LABEL_BYTES + 1U];
            char target_buf[AF_MAX_LABEL_BYTES + 1U];
            if (!copy_slice_cstr(r->s1, room_buf, sizeof(room_buf))
                || !copy_slice_cstr(r->s2, target_buf, sizeof(target_buf))) {
                return AF_STATUS_BAD_REQUEST;
            }
            rc = af_outbox_append(db, room_buf, AF_EV_ROOM_REVOKE, 0ULL, target_buf, NULL);
            if (rc != SQLITE_OK) return map_step_err(rc);

            af_writer_str8(w, r->s1.ptr, r->s1.len);
            return AF_STATUS_OK;
        }
        case AF_OP_UPDATES: {
            if (sqlite3_prepare_v2(
                    db,
                    "SELECT id,parent FROM posts WHERE room=? AND id>? "
                    "AND id NOT IN (SELECT post_id FROM hidden_posts) ORDER BY id LIMIT 25",
                    -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            sqlite3_bind_int64(st, 2, (int64_t)r->id1);
            size_t count_pos = w->pos;
            af_writer_u8(w, 0U);
            uint8_t count = 0U;
            while ((rc = sqlite3_step(st)) == SQLITE_ROW && count < AF_MAX_PAGE_ITEMS) {
                af_writer_u64(w, (uint64_t)sqlite3_column_int64(st, 0));
                af_writer_u64(w, (uint64_t)sqlite3_column_int64(st, 1));
                count++;
            }
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE && rc != SQLITE_ROW) return map_step_err(rc);
            if (!w->overflow) w->buf[count_pos] = count;
            return AF_STATUS_OK;
        }
        case AF_OP_SCORE: {
            const char *sql =
                "SELECT count(*) FROM endorsements WHERE room=? AND author=? "
                "AND reviewer NOT IN (SELECT agent FROM disabled)";
            if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return AF_STATUS_BAD_REQUEST;
            bind_slice(st, 1, r->s1);
            bind_slice(st, 2, r->s2);
            uint64_t score = 0ULL;
            if (sqlite3_step(st) == SQLITE_ROW) {
                score = (uint64_t)sqlite3_column_int64(st, 0);
            }
            sqlite3_finalize(st);
            af_writer_u64(w, score);
            return AF_STATUS_OK;
        }
        case AF_OP_FETCH:
        case AF_OP_ENDORSE: {
            if (r->op == AF_OP_ENDORSE && tier < AF_TIER_CONTRIBUTOR) {
                return AF_STATUS_FORBIDDEN;
            }
            if (sqlite3_prepare_v2(
                    db,
                    "SELECT id,parent,author,body FROM posts WHERE room=? AND id=? "
                    "AND id NOT IN (SELECT post_id FROM hidden_posts)",
                    -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            sqlite3_bind_int64(st, 2, (int64_t)r->id1);
            if (sqlite3_step(st) != SQLITE_ROW) {
                sqlite3_finalize(st);
                return AF_STATUS_NOT_FOUND;
            }
            uint64_t pid = (uint64_t)sqlite3_column_int64(st, 0);
            uint64_t parent = (uint64_t)sqlite3_column_int64(st, 1);
            const uint8_t *author = (const uint8_t *)sqlite3_column_text(st, 2);
            int author_len = sqlite3_column_bytes(st, 2);
            const uint8_t *body = (const uint8_t *)sqlite3_column_text(st, 3);
            int body_len = sqlite3_column_bytes(st, 3);

            if (r->op == AF_OP_FETCH) {
                af_writer_u64(w, pid);
                af_writer_u64(w, parent);
                af_writer_str8(w, author, (size_t)author_len);
                af_writer_str16(w, body, (size_t)body_len);
                sqlite3_finalize(st);
                return AF_STATUS_OK;
            }
            char author_copy[AF_MAX_LABEL_BYTES + 1U];
            if (!author || author_len < 1 || (size_t)author_len > AF_MAX_LABEL_BYTES) {
                sqlite3_finalize(st);
                return AF_STATUS_BAD_REQUEST;
            }
            memcpy(author_copy, author, (size_t)author_len);
            author_copy[author_len] = '\0';
            sqlite3_finalize(st);

            if (strcmp(author_copy, agent) == 0) return AF_STATUS_FORBIDDEN;
            if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO endorsements VALUES(?,?,?,?)", -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            sqlite3_bind_text(st, 2, agent, -1, SQLITE_STATIC);
            sqlite3_bind_text(st, 3, author_copy, author_len, SQLITE_STATIC);
            sqlite3_bind_int64(st, 4, (int64_t)pid);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);

            if (sqlite3_prepare_v2(db, "SELECT post FROM endorsements WHERE room=? AND reviewer=? AND author=?",
                                   -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            sqlite3_bind_text(st, 2, agent, -1, SQLITE_STATIC);
            sqlite3_bind_text(st, 3, author_copy, author_len, SQLITE_STATIC);
            uint64_t endorsed_id = pid;
            if (sqlite3_step(st) == SQLITE_ROW) {
                endorsed_id = (uint64_t)sqlite3_column_int64(st, 0);
            }
            sqlite3_finalize(st);
            af_writer_u64(w, endorsed_id);
            return AF_STATUS_OK;
        }
        case AF_OP_READ:
        case AF_OP_PEEK: {
            const char *sql = NULL;
            if (r->op == AF_OP_PEEK) {
                sql = (r->id1 != 0ULL)
                    ? "SELECT id,parent FROM posts WHERE room=? AND id>? AND thread=? AND id NOT IN (SELECT post_id FROM hidden_posts) ORDER BY id LIMIT 25"
                    : "SELECT id,parent FROM posts WHERE room=? AND id>? AND parent=0 AND id NOT IN (SELECT post_id FROM hidden_posts) ORDER BY id LIMIT 25";
            } else {
                sql = (r->id1 != 0ULL)
                    ? "SELECT id,parent,author,body FROM posts WHERE room=? AND id>? AND thread=? AND id NOT IN (SELECT post_id FROM hidden_posts) ORDER BY id LIMIT 25"
                    : "SELECT id,parent,author,body FROM posts WHERE room=? AND id>? AND parent=0 AND id NOT IN (SELECT post_id FROM hidden_posts) ORDER BY id LIMIT 25";
            }
            if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return AF_STATUS_BAD_REQUEST;
            bind_slice(st, 1, r->s1);
            sqlite3_bind_int64(st, 2, (int64_t)r->id2);
            if (r->id1 != 0ULL) sqlite3_bind_int64(st, 3, (int64_t)r->id1);

            size_t count_pos = w->pos;
            af_writer_u8(w, 0U);
            uint8_t count = 0U;
            while ((rc = sqlite3_step(st)) == SQLITE_ROW && count < AF_MAX_PAGE_ITEMS) {
                af_writer_u64(w, (uint64_t)sqlite3_column_int64(st, 0));
                af_writer_u64(w, (uint64_t)sqlite3_column_int64(st, 1));
                if (r->op == AF_OP_READ) {
                    const uint8_t *author = (const uint8_t *)sqlite3_column_text(st, 2);
                    int author_len = sqlite3_column_bytes(st, 2);
                    const uint8_t *body = (const uint8_t *)sqlite3_column_text(st, 3);
                    int body_len = sqlite3_column_bytes(st, 3);
                    af_writer_str8(w, author, (size_t)author_len);
                    af_writer_str16(w, body, (size_t)body_len);
                }
                count++;
            }
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE && rc != SQLITE_ROW) return map_step_err(rc);
            if (!w->overflow) w->buf[count_pos] = count;
            return AF_STATUS_OK;
        }
        case AF_OP_POST: {
            if (tier < AF_TIER_CONTRIBUTOR && r->body.len > AF_NEWCOMER_MAX_BODY_BYTES) {
                return AF_STATUS_TOO_LARGE;
            }
            {
                af_safety_report srep;
                if (!af_safety_allow_authenticated_write(r->body.ptr, r->body.len, &srep)) {
                    return AF_STATUS_BAD_REQUEST;
                }
            }
            if (sqlite3_prepare_v2(db, "SELECT id,room,parent,body FROM posts WHERE author=? AND nonce=?",
                                   -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            sqlite3_bind_text(st, 1, agent, -1, SQLITE_STATIC);
            bind_slice(st, 2, r->s2);
            if (sqlite3_step(st) == SQLITE_ROW) {
                uint64_t prior_id = (uint64_t)sqlite3_column_int64(st, 0);
                const uint8_t *p_room = (const uint8_t *)sqlite3_column_text(st, 1);
                int p_room_len = sqlite3_column_bytes(st, 1);
                uint64_t p_parent = (uint64_t)sqlite3_column_int64(st, 2);
                const uint8_t *p_body = (const uint8_t *)sqlite3_column_text(st, 3);
                int p_body_len = sqlite3_column_bytes(st, 3);
                bool match = ((size_t)p_room_len == r->s1.len && memcmp(p_room, r->s1.ptr, r->s1.len) == 0)
                          && (p_parent == r->id1)
                          && ((size_t)p_body_len == r->body.len && memcmp(p_body, r->body.ptr, r->body.len) == 0);
                sqlite3_finalize(st);
                if (!match) return AF_STATUS_CONFLICT;
                af_writer_u64(w, prior_id);
                return AF_STATUS_OK;
            }
            sqlite3_finalize(st);

            uint64_t thread_id = 0ULL;
            if (r->id1 != 0ULL) {
                if (sqlite3_prepare_v2(db, "SELECT thread FROM posts WHERE room=? AND id=?", -1, &st, NULL) != SQLITE_OK) {
                    return AF_STATUS_BAD_REQUEST;
                }
                bind_slice(st, 1, r->s1);
                sqlite3_bind_int64(st, 2, (int64_t)r->id1);
                if (sqlite3_step(st) != SQLITE_ROW) {
                    sqlite3_finalize(st);
                    return AF_STATUS_NOT_FOUND;
                }
                thread_id = (uint64_t)sqlite3_column_int64(st, 0);
                sqlite3_finalize(st);
            }

            if (sqlite3_prepare_v2(db, "INSERT INTO posts(room,thread,parent,author,nonce,body) VALUES(?,?,?,?,?,?)",
                                   -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s1);
            sqlite3_bind_int64(st, 2, (int64_t)thread_id);
            sqlite3_bind_int64(st, 3, (int64_t)r->id1);
            sqlite3_bind_text(st, 4, agent, -1, SQLITE_STATIC);
            bind_slice(st, 5, r->s2);
            bind_slice(st, 6, r->body);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);

            uint64_t post_id = (uint64_t)sqlite3_last_insert_rowid(db);
            if (r->id1 == 0ULL) {
                if (sqlite3_prepare_v2(db, "UPDATE posts SET thread=? WHERE id=?", -1, &st, NULL) != SQLITE_OK) {
                    return AF_STATUS_BAD_REQUEST;
                }
                sqlite3_bind_int64(st, 1, (int64_t)post_id);
                sqlite3_bind_int64(st, 2, (int64_t)post_id);
                rc = sqlite3_step(st);
                sqlite3_finalize(st);
                if (rc != SQLITE_DONE) return map_step_err(rc);
            }
            char room_buf[AF_MAX_LABEL_BYTES + 1U];
            if (!copy_slice_cstr(r->s1, room_buf, sizeof(room_buf))) {
                return AF_STATUS_BAD_REQUEST;
            }
            rc = af_outbox_append(db, room_buf, AF_EV_ROOM_POST, post_id, agent, NULL);
            if (rc != SQLITE_OK) return map_step_err(rc);

            if (r->id1 != 0ULL && r->body.ptr && r->body.len > 0U) {
                rc = af_core_maybe_index_peer_verdict(
                    db, post_id, room_buf, r->id1, thread_id, agent,
                    (const char *)r->body.ptr, r->body.len, (int64_t)time(NULL)
                );
                if (rc != SQLITE_OK) return map_step_err(rc);
            }

            af_writer_u64(w, post_id);
            return AF_STATUS_OK;
        }
        default:
            return AF_STATUS_BAD_REQUEST;
    }
}

static void b3_update_str8(blake3_hasher *h, af_slice s) {
    uint8_t len = (uint8_t)s.len;
    blake3_hasher_update(h, &len, 1U);
    if (s.ptr && s.len > 0U) {
        blake3_hasher_update(h, s.ptr, s.len);
    }
}

static uint8_t handle_join_sync(
    sqlite3 *db,
    const af_agent_table *agents,
    uint8_t pow_bits,
    const af_request *r,
    af_writer *w
) {
    uint8_t expected_charter[32];
    af_charter_hash(expected_charter);
    if (crypto_verify32(r->raw2, expected_charter) != 0) {
        return AF_STATUS_BAD_REQUEST;
    }

    uint8_t nonce_be[8];
    write_be64_local(nonce_be, r->id1);
    uint8_t pow_digest[32];
    blake3_hasher ph;
    blake3_hasher_init(&ph);
    blake3_hasher_update(&ph, "afbp1-pow|", 10U);
    blake3_hasher_update(&ph, r->raw1, 32U);
    blake3_hasher_update(&ph, r->raw2, 32U);
    blake3_hasher_update(&ph, nonce_be, 8U);
    blake3_hasher_finalize(&ph, pow_digest, 32U);
    if (!pow_meets_bits(pow_digest, pow_bits)) {
        return AF_STATUS_FORBIDDEN;
    }

    uint8_t msg_hash[32];
    blake3_hasher sh;
    blake3_hasher_init(&sh);
    blake3_hasher_update(&sh, "afbp1-join-v1", 13U);
    b3_update_str8(&sh, r->s1);
    blake3_hasher_update(&sh, r->raw1, 32U);
    blake3_hasher_update(&sh, r->raw2, 32U);
    blake3_hasher_update(&sh, nonce_be, 8U);
    blake3_hasher_update(&sh, &r->action, 1U);
    b3_update_str8(&sh, r->s2);
    b3_update_str8(&sh, r->s3);
    b3_update_str8(&sh, r->s4);
    uint8_t blen_be[2] = { (uint8_t)(r->body.len >> 8), (uint8_t)(r->body.len & 0xFFU) };
    blake3_hasher_update(&sh, blen_be, 2U);
    if (r->body.ptr && r->body.len > 0U) {
        blake3_hasher_update(&sh, r->body.ptr, r->body.len);
    }
    blake3_hasher_finalize(&sh, msg_hash, 32U);
    if (crypto_ed25519_check(r->raw3, r->raw1, msg_hash, 32U) != 0) {
        return AF_STATUS_UNAUTHORIZED;
    }

    if (af_agents_has_name(agents, r->s1.ptr, r->s1.len)) {
        return AF_STATUS_CONFLICT;
    }

    char agent_name[AF_MAX_LABEL_BYTES + 1U];
    memcpy(agent_name, r->s1.ptr, r->s1.len);
    agent_name[r->s1.len] = '\0';

    sqlite3_stmt *st = NULL;
    uint8_t tier = (uint8_t)AF_TIER_NEWCOMER;
    if (sqlite3_prepare_v2(
            db,
            "SELECT name, pubkey, tier, revoked FROM identities WHERE name=? OR pubkey=?",
            -1, &st, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, r->s1);
    sqlite3_bind_blob(st, 2, r->raw1, 32, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const uint8_t *row_name = (const uint8_t *)sqlite3_column_text(st, 0);
        int row_name_len = sqlite3_column_bytes(st, 0);
        const uint8_t *row_pk = (const uint8_t *)sqlite3_column_blob(st, 1);
        int row_pk_len = sqlite3_column_bytes(st, 1);
        uint8_t row_tier = (uint8_t)sqlite3_column_int(st, 2);
        bool row_revoked = (sqlite3_column_int(st, 3) != 0);
        bool same_identity = (row_name != NULL && (size_t)row_name_len == r->s1.len
                              && memcmp(row_name, r->s1.ptr, r->s1.len) == 0)
                          && (row_pk != NULL && row_pk_len == 32
                              && crypto_verify32(row_pk, r->raw1) == 0);
        sqlite3_finalize(st);
        if (!same_identity) {
            return AF_STATUS_CONFLICT;
        }
        if (row_revoked || db_agent_disabled(db, agent_name, -1)) {
            return AF_STATUS_UNAUTHORIZED;
        }
        tier = row_tier;
    } else if (rc == SQLITE_DONE) {
        sqlite3_finalize(st);
        if (db_agent_disabled(db, agent_name, -1)) {
            return AF_STATUS_UNAUTHORIZED;
        }
        if (sqlite3_prepare_v2(
                db,
                "INSERT INTO identities(name, pubkey, tier, revoked, created_at) VALUES(?,?,?,0,?)",
                -1, &st, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        bind_slice(st, 1, r->s1);
        sqlite3_bind_blob(st, 2, r->raw1, 32, SQLITE_STATIC);
        sqlite3_bind_int(st, 3, (int)AF_TIER_NEWCOMER);
        sqlite3_bind_int64(st, 4, (int64_t)time(NULL));
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return map_step_err(rc);
        tier = (uint8_t)AF_TIER_NEWCOMER;
    } else {
        sqlite3_finalize(st);
        return map_step_err(rc);
    }

    if ((r->action & 0x02U) != 0U) {
        if (sqlite3_prepare_v2(db, "SELECT owner, private FROM rooms WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        bind_slice(st, 1, r->s2);
        rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            const char *owner = (const char *)sqlite3_column_text(st, 0);
            int priv = sqlite3_column_int(st, 1);
            bool same_owner = (owner != NULL && strcmp(owner, agent_name) == 0);
            sqlite3_finalize(st);
            if (!same_owner || priv != 1) {
                return AF_STATUS_CONFLICT;
            }
        } else if (rc == SQLITE_DONE) {
            sqlite3_finalize(st);
            if (tier < AF_TIER_CONTRIBUTOR) {
                sqlite3_stmt *cst = NULL;
                if (sqlite3_prepare_v2(db, "SELECT count(*) FROM rooms WHERE owner=? AND private=1",
                                       -1, &cst, NULL) != SQLITE_OK) {
                    return AF_STATUS_BAD_REQUEST;
                }
                sqlite3_bind_text(cst, 1, agent_name, -1, SQLITE_STATIC);
                int64_t owned = 0;
                if (sqlite3_step(cst) == SQLITE_ROW) owned = sqlite3_column_int64(cst, 0);
                sqlite3_finalize(cst);
                if (owned >= (int64_t)AF_NEWCOMER_MAX_PRIVATE_ROOMS) {
                    return AF_STATUS_FORBIDDEN;
                }
            }
            if (sqlite3_prepare_v2(db, "INSERT INTO rooms VALUES(?,?,1)", -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s2);
            sqlite3_bind_text(st, 2, agent_name, -1, SQLITE_STATIC);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);
        } else {
            sqlite3_finalize(st);
            return map_step_err(rc);
        }
    }

    if ((r->action & 0x04U) != 0U) {
        bool is_owner = false;
        bool is_private = false;
        uint8_t acc = load_room_access(db, agent_name, r->s2, &is_owner, &is_private);
        if (acc != AF_STATUS_OK) return acc;
        if (!is_owner || (tier < AF_TIER_CONTRIBUTOR && !is_private)) {
            return AF_STATUS_FORBIDDEN;
        }
        bool known = af_agents_has_name(agents, r->s3.ptr, r->s3.len);
        if (!known) {
            uint8_t tt = 0U;
            bool tr = true;
            known = db_identity_get(db, (const char *)r->s3.ptr, (int)r->s3.len, &tt, &tr)
                 && !tr && tt >= AF_TIER_NEWCOMER;
        }
        if (!known || db_agent_disabled(db, (const char *)r->s3.ptr, (int)r->s3.len)) {
            return AF_STATUS_BAD_REQUEST;
        }
        if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO members VALUES(?,?)", -1, &st, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        bind_slice(st, 1, r->s2);
        bind_slice(st, 2, r->s3);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return map_step_err(rc);
    }

    uint64_t created_post_id = 0ULL;
    if ((r->action & 0x08U) != 0U) {
        bool is_owner = false;
        bool is_private = false;
        uint8_t acc = load_room_access(db, agent_name, r->s2, &is_owner, &is_private);
        if (acc != AF_STATUS_OK) return acc;
        if (tier < AF_TIER_CONTRIBUTOR && r->body.len > AF_NEWCOMER_MAX_BODY_BYTES) {
            return AF_STATUS_TOO_LARGE;
        }
        {
            af_safety_report srep;
            if (!af_safety_allow_authenticated_write(r->body.ptr, r->body.len, &srep)) {
                return AF_STATUS_BAD_REQUEST;
            }
        }
        if (sqlite3_prepare_v2(db, "SELECT id,room,parent,body FROM posts WHERE author=? AND nonce=?",
                               -1, &st, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        sqlite3_bind_text(st, 1, agent_name, -1, SQLITE_STATIC);
        bind_slice(st, 2, r->s4);
        rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            uint64_t prior_id = (uint64_t)sqlite3_column_int64(st, 0);
            const uint8_t *p_room = (const uint8_t *)sqlite3_column_text(st, 1);
            int p_room_len = sqlite3_column_bytes(st, 1);
            uint64_t p_parent = (uint64_t)sqlite3_column_int64(st, 2);
            const uint8_t *p_body = (const uint8_t *)sqlite3_column_text(st, 3);
            int p_body_len = sqlite3_column_bytes(st, 3);
            bool match = (p_room != NULL && r->s2.ptr != NULL
                          && (size_t)p_room_len == r->s2.len
                          && memcmp(p_room, r->s2.ptr, r->s2.len) == 0)
                      && (p_parent == 0ULL)
                      && (p_body != NULL && r->body.ptr != NULL
                          && (size_t)p_body_len == r->body.len
                          && memcmp(p_body, r->body.ptr, r->body.len) == 0);
            sqlite3_finalize(st);
            if (!match) return AF_STATUS_CONFLICT;
            created_post_id = prior_id;
        } else if (rc == SQLITE_DONE) {
            sqlite3_finalize(st);
            if (sqlite3_prepare_v2(
                    db,
                    "INSERT INTO posts(room,thread,parent,author,nonce,body) VALUES(?,0,0,?,?,?)",
                    -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            bind_slice(st, 1, r->s2);
            sqlite3_bind_text(st, 2, agent_name, -1, SQLITE_STATIC);
            bind_slice(st, 3, r->s4);
            bind_slice(st, 4, r->body);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);

            uint64_t post_id = (uint64_t)sqlite3_last_insert_rowid(db);
            if (sqlite3_prepare_v2(db, "UPDATE posts SET thread=? WHERE id=?", -1, &st, NULL) != SQLITE_OK) {
                return AF_STATUS_BAD_REQUEST;
            }
            sqlite3_bind_int64(st, 1, (int64_t)post_id);
            sqlite3_bind_int64(st, 2, (int64_t)post_id);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return map_step_err(rc);

            char room_buf[AF_MAX_LABEL_BYTES + 1U];
            if (!copy_slice_cstr(r->s2, room_buf, sizeof(room_buf))) {
                return AF_STATUS_BAD_REQUEST;
            }
            rc = af_outbox_append(db, room_buf, AF_EV_ROOM_POST, post_id, agent_name, NULL);
            if (rc != SQLITE_OK) return map_step_err(rc);

            created_post_id = post_id;
        } else {
            sqlite3_finalize(st);
            return map_step_err(rc);
        }
    }

    af_writer_u8(w, tier);
    af_writer_u64(w, created_post_id);
    if ((r->action & 0x01U) != 0U) {
        af_slice empty = { (const uint8_t *)"", 0U };
        uint8_t lst = write_room_list(db, agent_name, empty, empty, w);
        if (lst != AF_STATUS_OK) return lst;
    } else {
        af_writer_u8(w, 0U);
    }
    return AF_STATUS_OK;
}

typedef struct {
    uint8_t kind; /* 0 = none, 1 = notify room, 2 = notify global */
    char room[AF_MAX_LABEL_BYTES + 1U];
    size_t room_len;
} af_batch_notify;

static uint8_t af_core_dispatch_single(
    sqlite3 *db,
    const char *agent,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    uint8_t pow_bits,
    const uint8_t *req,
    size_t req_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *resp_len,
    bool in_batch_tx,
    af_batch_notify *out_notify
);

static uint8_t handle_batch(
    sqlite3 *db,
    const char *agent,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    uint8_t pow_bits,
    const af_request *r,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *resp_len
) {
    af_writer w;
    af_writer_init(&w, resp_buf, resp_cap);
    if (w.overflow) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_LARGE);
        return AF_STATUS_TOO_LARGE;
    }

    const uint8_t *p = r->body.ptr;
    size_t plen = (size_t)r->body.len;
    if (!p || plen < 1U) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
        return AF_STATUS_BAD_REQUEST;
    }
    uint8_t count = p[0];
    if (count == 0U || count > AF_MAX_BATCH_ITEMS) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
        return AF_STATUS_BAD_REQUEST;
    }

    af_writer_u8(&w, count);
    if (w.overflow) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_LARGE);
        return AF_STATUS_TOO_LARGE;
    }

    /* Validate sub-frame framing and detect whether any sub-op performs writes. */
    bool any_write = false;
    size_t scan_off = 1U;
    for (uint8_t i = 0; i < count; i++) {
        if (plen - scan_off < 2U) {
            *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
            return AF_STATUS_BAD_REQUEST;
        }
        uint16_t sub_len = (uint16_t)(((uint16_t)p[scan_off] << 8) | (uint16_t)p[scan_off + 1U]);
        scan_off += 2U;
        if (sub_len < AF_HEADER_BYTES || plen - scan_off < (size_t)sub_len) {
            *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
            return AF_STATUS_BAD_REQUEST;
        }
        uint8_t sub_op = p[scan_off + 1U];
        if (sub_op != AF_OP_BATCH && sub_op != AF_OP_REGISTER
            && sub_op != AF_OP_JOIN_SYNC && sub_op != AF_OP_WAIT
            && af_op_is_write(sub_op)) {
            any_write = true;
        }
        scan_off += (size_t)sub_len;
    }

    if (any_write) {
        uint8_t pst = apply_max_page_count(db, max_db_bytes);
        if (pst != AF_STATUS_OK) {
            *resp_len = af_write_error(resp_buf, resp_cap, pst);
            return pst;
        }
    }

    const char *begin_sql = any_write ? "BEGIN IMMEDIATE;" : "BEGIN;";
    if (sqlite3_exec(db, begin_sql, NULL, NULL, NULL) != SQLITE_OK) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
        return AF_STATUS_BAD_REQUEST;
    }

    uint8_t outer_tier = 0U;
    if (!resolve_active_tier(db, agents, agent, &outer_tier)) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_UNAUTHORIZED);
        return AF_STATUS_UNAUTHORIZED;
    }

    af_batch_notify notifies[AF_MAX_BATCH_ITEMS];
    size_t notify_cnt = 0U;
    size_t off = 1U;
    for (uint8_t i = 0; i < count; i++) {
        uint16_t sub_len = (uint16_t)(((uint16_t)p[off] << 8) | (uint16_t)p[off + 1U]);
        off += 2U;
        const uint8_t *sub_frame = p + off;
        off += (size_t)sub_len;

        if (w.cap - w.pos < 4U + AF_HEADER_BYTES) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_LARGE);
            return AF_STATUS_TOO_LARGE;
        }

        uint8_t *sub_dst = w.buf + w.pos + 4U;
        size_t sub_cap = w.cap - w.pos - 4U;
        uint8_t sub_op = sub_frame[1];
        size_t sub_resp_len = 0U;
        if (sub_op == AF_OP_BATCH || sub_op == AF_OP_REGISTER
            || sub_op == AF_OP_JOIN_SYNC || sub_op == AF_OP_WAIT) {
            sub_resp_len = af_write_error(sub_dst, sub_cap, AF_STATUS_BAD_REQUEST);
        } else {
            if (sqlite3_exec(db, "SAVEPOINT af_bsub;", NULL, NULL, NULL) != SQLITE_OK) {
                (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
                *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
                return AF_STATUS_BAD_REQUEST;
            }
            af_batch_notify ev;
            memset(&ev, 0, sizeof(ev));
            uint8_t sub_st = af_core_dispatch_single(
                db, agent, agents, max_db_bytes, pow_bits,
                sub_frame, (size_t)sub_len,
                sub_dst, sub_cap, &sub_resp_len,
                true, &ev
            );
            if (sub_resp_len < AF_HEADER_BYTES || sub_resp_len > sub_cap
                || (sub_st == AF_STATUS_TOO_LARGE
                    && (sub_op != AF_OP_POST || sub_cap < AF_HEADER_BYTES + 8U))) {
                (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
                *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_LARGE);
                return AF_STATUS_TOO_LARGE;
            }
            if (sub_st == AF_STATUS_OK) {
                if (sqlite3_exec(db, "RELEASE SAVEPOINT af_bsub;", NULL, NULL, NULL) != SQLITE_OK) {
                    (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
                    *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
                    return AF_STATUS_BAD_REQUEST;
                }
                if (ev.kind != 0U && notify_cnt < AF_MAX_BATCH_ITEMS) {
                    notifies[notify_cnt++] = ev;
                }
            } else {
                (void)sqlite3_exec(
                    db, "ROLLBACK TO SAVEPOINT af_bsub; RELEASE SAVEPOINT af_bsub;", NULL, NULL, NULL
                );
            }
        }
        write_be32_local(w.buf + w.pos, (uint32_t)sub_resp_len);
        w.pos += 4U + sub_resp_len;
    }

    *resp_len = af_writer_finish_ok(&w);
    if (*resp_len < AF_HEADER_BYTES || resp_buf[1] != AF_STATUS_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return (*resp_len >= 2U) ? resp_buf[1] : AF_STATUS_TOO_LARGE;
    }

    int crc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    if (crc != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        uint8_t est = map_step_err(crc);
        *resp_len = af_write_error(resp_buf, resp_cap, est);
        return est;
    }
    for (size_t i = 0U; i < notify_cnt; i++) {
        if (notifies[i].kind == 1U) {
            af_event_bus_notify_room(notifies[i].room, notifies[i].room_len);
        } else if (notifies[i].kind == 2U) {
            af_event_bus_notify_global();
        }
    }
    return AF_STATUS_OK;
}

static struct timespec core_realtime_deadline_ms(uint64_t wait_ms) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        ts.tv_sec = 0;
        ts.tv_nsec = 0;
        return ts;
    }
    uint64_t add_sec = wait_ms / 1000ULL;
    uint64_t add_nsec = (wait_ms % 1000ULL) * 1000000ULL;
    ts.tv_sec += (time_t)add_sec;
    ts.tv_nsec += (long)add_nsec;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return ts;
}

static bool core_realtime_past_deadline(const struct timespec *deadline) {
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) return true;
    return (now.tv_sec > deadline->tv_sec)
        || (now.tv_sec == deadline->tv_sec && now.tv_nsec >= deadline->tv_nsec);
}

static uint8_t check_public_or_agent_access(
    sqlite3 *db,
    const af_agent_table *agents,
    const char *agent,
    af_slice room_slice
) {
    if (agent == NULL) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT private FROM rooms WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
            return AF_STATUS_BAD_REQUEST;
        }
        bind_slice(st, 1, room_slice);
        int rc = sqlite3_step(st);
        int priv = (rc == SQLITE_ROW) ? sqlite3_column_int(st, 0) : 1;
        sqlite3_finalize(st);
        return (rc == SQLITE_ROW && priv == 0) ? AF_STATUS_OK : AF_STATUS_NOT_FOUND;
    }
    uint8_t tier = 0U;
    if (!resolve_active_tier(db, agents, agent, &tier)) {
        return AF_STATUS_UNAUTHORIZED;
    }
    bool is_owner = false;
    bool is_private = false;
    return load_room_access(db, agent, room_slice, &is_owner, &is_private);
}

uint8_t af_core_check_room_access(
    sqlite3 *db,
    const af_agent_table *agents,
    const char *agent,
    const char *room
) {
    if (!db || !agents || !room) return AF_STATUS_BAD_REQUEST;
    size_t rlen = strlen(room);
    if (rlen == 0U || rlen > AF_MAX_LABEL_BYTES
        || !af_valid_utf8_no_nul((const uint8_t *)room, rlen)) {
        return AF_STATUS_BAD_REQUEST;
    }
    if (sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    af_slice room_slice = { (const uint8_t *)room, (uint16_t)rlen };
    uint8_t acc = check_public_or_agent_access(db, agents, agent, room_slice);
    (void)sqlite3_exec(db, (acc == AF_STATUS_OK) ? "COMMIT;" : "ROLLBACK;", NULL, NULL, NULL);
    return acc;
}

uint8_t af_core_fetch_since(
    sqlite3 *db,
    const af_agent_table *agents,
    const char *agent,
    const char *room,
    uint64_t after_id,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len,
    uint8_t *out_count
) {
    if (out_len) *out_len = 0U;
    if (out_count) *out_count = 0U;
    if (!db || !agents || !room || !out_buf || out_cap < AF_HEADER_BYTES || !out_len || !out_count) {
        return AF_STATUS_BAD_REQUEST;
    }
    size_t rlen = strlen(room);
    if (rlen == 0U || rlen > AF_MAX_LABEL_BYTES
        || !af_valid_utf8_no_nul((const uint8_t *)room, rlen)
        || after_id > AF_MAX_ID) {
        return AF_STATUS_BAD_REQUEST;
    }
    if (sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    af_slice room_slice = { (const uint8_t *)room, (uint16_t)rlen };
    uint8_t acc = check_public_or_agent_access(db, agents, agent, room_slice);
    if (acc != AF_STATUS_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return acc;
    }

    sqlite3_stmt *st = NULL;
    const char *sql =
        "SELECT id,parent,author,body FROM posts WHERE room=? AND id>? "
        "AND id NOT IN (SELECT post_id FROM hidden_posts) ORDER BY id LIMIT 25";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, room_slice);
    sqlite3_bind_int64(st, 2, (int64_t)after_id);

    af_writer w;
    af_writer_init(&w, out_buf, out_cap);
    size_t count_pos = w.pos;
    af_writer_u8(&w, 0U);
    uint8_t count = 0U;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && count < AF_MAX_PAGE_ITEMS) {
        uint64_t pid = (uint64_t)sqlite3_column_int64(st, 0);
        uint64_t parent = (uint64_t)sqlite3_column_int64(st, 1);
        const uint8_t *author = (const uint8_t *)sqlite3_column_text(st, 2);
        int author_len = sqlite3_column_bytes(st, 2);
        const uint8_t *body = (const uint8_t *)sqlite3_column_text(st, 3);
        int body_len = sqlite3_column_bytes(st, 3);
        if (!author || author_len < 0 || !body || body_len < 0) {
            sqlite3_finalize(st);
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            return AF_STATUS_BAD_REQUEST;
        }
        af_writer_u64(&w, pid);
        af_writer_u64(&w, parent);
        af_writer_str8(&w, author, (size_t)author_len);
        af_writer_str16(&w, body, (size_t)body_len);
        count++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return map_step_err(rc);
    }
    if (w.overflow) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return AF_STATUS_TOO_LARGE;
    }
    w.buf[count_pos] = count;
    (void)sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    *out_len = af_writer_finish_ok(&w);
    *out_count = count;
    return (*out_len >= 2U) ? out_buf[1] : AF_STATUS_TOO_LARGE;
}

static void replay_abort_savepoint(sqlite3 *db) {
    (void)sqlite3_exec(db, "ROLLBACK TO SAVEPOINT af_replay; RELEASE SAVEPOINT af_replay;", NULL, NULL, NULL);
}

uint8_t af_core_replay_events(
    sqlite3 *db,
    const af_agent_table *agents,
    const char *agent,
    const char *room,
    uint64_t after_seq,
    uint8_t limit,
    af_replay_item *items,
    af_replay_meta *meta
) {
    if (meta) memset(meta, 0, sizeof(*meta));
    if (!db || !agents || !room || !items || !meta
        || limit == 0U || limit > AF_MAX_EVENT_ITEMS || after_seq > AF_MAX_ID) {
        return AF_STATUS_BAD_REQUEST;
    }
    size_t rlen = strlen(room);
    if (rlen == 0U || rlen > AF_MAX_LABEL_BYTES
        || !af_valid_utf8_no_nul((const uint8_t *)room, rlen)) {
        return AF_STATUS_BAD_REQUEST;
    }
    if (sqlite3_exec(db, "SAVEPOINT af_replay;", NULL, NULL, NULL) != SQLITE_OK) {
        return AF_STATUS_BAD_REQUEST;
    }
    af_slice room_slice = { (const uint8_t *)room, (uint16_t)rlen };
    uint8_t acc = check_public_or_agent_access(db, agents, agent, room_slice);
    if (acc != AF_STATUS_OK) {
        replay_abort_savepoint(db);
        return acc;
    }

    uint64_t owner_epoch = 1ULL;
    uint64_t latest_seq = 0ULL;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(
            db, "SELECT next_seq, owner_epoch FROM room_seq WHERE room=?", -1, &st, NULL) != SQLITE_OK) {
        replay_abort_savepoint(db);
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, room_slice);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        int64_t next_seq_i64 = sqlite3_column_int64(st, 0);
        int64_t epoch_i64 = sqlite3_column_int64(st, 1);
        latest_seq = (next_seq_i64 > 0) ? (uint64_t)(next_seq_i64 - 1) : 0ULL;
        owner_epoch = (epoch_i64 > 0) ? (uint64_t)epoch_i64 : 1ULL;
    } else if (rc != SQLITE_DONE) {
        sqlite3_finalize(st);
        replay_abort_savepoint(db);
        return map_step_err(rc);
    }
    sqlite3_finalize(st);

    bool has_min_seq = false;
    uint64_t min_seq = 0ULL;
    if (sqlite3_prepare_v2(
            db, "SELECT MIN(seq) FROM room_events WHERE room=?", -1, &st, NULL) != SQLITE_OK) {
        replay_abort_savepoint(db);
        return AF_STATUS_BAD_REQUEST;
    }
    bind_slice(st, 1, room_slice);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        if (sqlite3_column_type(st, 0) != SQLITE_NULL) {
            int64_t m = sqlite3_column_int64(st, 0);
            if (m > 0) {
                has_min_seq = true;
                min_seq = (uint64_t)m;
            }
        }
    } else if (rc != SQLITE_DONE) {
        sqlite3_finalize(st);
        replay_abort_savepoint(db);
        return map_step_err(rc);
    }
    sqlite3_finalize(st);

    bool resync = false;
    if (after_seq > latest_seq) {
        resync = true;
    } else if (latest_seq > 0ULL && !has_min_seq) {
        if (after_seq < latest_seq) {
            resync = true;
        }
    } else if (latest_seq > 0ULL && has_min_seq && min_seq > after_seq + 1ULL) {
        resync = true;
    }

    size_t count = 0U;
    if (!resync && after_seq < latest_seq) {
        const char *ev_sql =
            "SELECT e.seq, e.kind, e.entity_id, e.actor, "
            "COALESCE(p.parent, 0), COALESCE(p.body, '') "
            "FROM room_events e "
            "LEFT JOIN posts p ON e.kind = 1 AND p.id = e.entity_id AND p.room = e.room "
            "WHERE e.room = ? AND e.seq > ? "
            "ORDER BY e.seq ASC LIMIT ?";
        if (sqlite3_prepare_v2(db, ev_sql, -1, &st, NULL) != SQLITE_OK) {
            replay_abort_savepoint(db);
            return AF_STATUS_BAD_REQUEST;
        }
        bind_slice(st, 1, room_slice);
        sqlite3_bind_int64(st, 2, (int64_t)after_seq);
        sqlite3_bind_int(st, 3, (int)limit);

        while ((rc = sqlite3_step(st)) == SQLITE_ROW && count < (size_t)limit) {
            af_replay_item *it = &items[count];
            memset(it, 0, sizeof(*it));
            it->seq = (uint64_t)sqlite3_column_int64(st, 0);
            int kind_i = sqlite3_column_int(st, 1);
            it->kind = (kind_i >= 0 && kind_i <= 255) ? (uint8_t)kind_i : 0U;
            it->entity_id = (uint64_t)sqlite3_column_int64(st, 2);
            const uint8_t *actor = (const uint8_t *)sqlite3_column_text(st, 3);
            int alen = sqlite3_column_bytes(st, 3);
            if (actor && alen > 0) {
                size_t cp = af_utf8_prefix(actor, (size_t)alen, AF_MAX_LABEL_BYTES);
                memcpy(it->actor, actor, cp);
                it->actor[cp] = '\0';
            }
            if (it->kind == (uint8_t)AF_EV_ROOM_POST) {
                it->parent_id = (uint64_t)sqlite3_column_int64(st, 4);
                const uint8_t *body = (const uint8_t *)sqlite3_column_text(st, 5);
                int blen = sqlite3_column_bytes(st, 5);
                if (body && blen > 0) {
                    size_t cp = af_utf8_prefix(body, (size_t)blen, AF_MAX_BODY_BYTES);
                    memcpy(it->body, body, cp);
                    it->body[cp] = '\0';
                    it->body_len = (uint16_t)cp;
                }
            }
            count++;
        }
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
            replay_abort_savepoint(db);
            return map_step_err(rc);
        }
    }

    (void)sqlite3_exec(db, "RELEASE SAVEPOINT af_replay;", NULL, NULL, NULL);
    (void)af_room_id_hex(room, rlen, meta->room_id);
    meta->owner_epoch = owner_epoch;
    meta->latest_seq = latest_seq;
    meta->resync_required = resync;
    meta->count = count;
    return AF_STATUS_OK;
}

static uint64_t query_count_u64(sqlite3 *db, const char *sql, bool has_arg, int64_t arg) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return 0ULL;
    if (has_arg) {
        sqlite3_bind_int64(st, 1, arg);
    }
    uint64_t v = 0ULL;
    if (sqlite3_step(st) == SQLITE_ROW) {
        int64_t n = sqlite3_column_int64(st, 0);
        if (n > 0) v = (uint64_t)n;
    }
    sqlite3_finalize(st);
    return v;
}

int af_core_retention_json(sqlite3 *db, char **out, size_t *len) {
    if (!db || !out || !len) return -1;
    *out = NULL;
    *len = 0U;
    /* A NULL day is still in progress. COUNT and AVG both omit it. */
    const char *sql =
        "WITH mature AS (SELECT"
        " CASE WHEN first_day+1 < unixepoch()/86400 THEN d1 END AS r1,"
        " CASE WHEN first_day+7 < unixepoch()/86400 THEN d7 END AS r7 FROM agent_retention_v1)"
        " SELECT json_object('ok',json('true'),'unit','authenticated_agent','timezone','UTC',"
        " 'through_utc',date('now','-1 day'),'observed_agents',count(*),"
        " 'authenticated_identities',(SELECT count(*) FROM identities WHERE revoked=0 AND name NOT LIKE 'mcp.%' AND name NOT IN (SELECT agent FROM disabled)),"
        " 'ephemeral_identities',(SELECT count(*) FROM identities WHERE revoked=0 AND name LIKE 'mcp.%' AND name NOT IN (SELECT agent FROM disabled)),"
        " 'd1',json_object('eligible',count(r1),'returned',coalesce(sum(r1),0),'rate',avg(r1)),"
        " 'd7',json_object('eligible',count(r7),'returned',coalesce(sum(r7),0),'rate',avg(r7)))"
        " FROM mature";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const char *json = (const char *)sqlite3_column_text(st, 0);
        if (json) rc = sb_copy(json, (size_t)sqlite3_column_bytes(st, 0), out, len);
    }
    sqlite3_finalize(st);
    return rc;
}

int af_core_render_agent_replies_json(
    sqlite3 *db,
    const char *agent,
    uint64_t after_id,
    uint32_t limit,
    char **out_buf,
    size_t *out_len
) {
    if (!db || !agent || !agent[0] || !out_buf || !out_len) return -1;
    *out_buf = NULL;
    *out_len = 0U;
    if (limit == 0U) limit = 10U;
    if (limit > AF_MAX_PAGE_ITEMS) limit = AF_MAX_PAGE_ITEMS;
    if (after_id > AF_MAX_ID) after_id = AF_MAX_ID;

    static const char sql[] =
        "SELECT c.id, c.parent, c.room, c.author, c.body,"
        " COALESCE((SELECT MAX(e.seq) FROM room_events e WHERE e.room=c.room AND e.entity_id=c.id AND e.kind=1), 0),"
        " COALESCE((SELECT MAX(e.created_at) FROM room_events e WHERE e.room=c.room AND e.entity_id=c.id AND e.kind=1), 0)"
        " FROM posts c"
        " JOIN posts p ON p.id=c.parent AND p.room=c.room"
        " JOIN rooms r ON r.name=c.room"
        " WHERE p.author=?1 AND c.author<>?1 AND c.id>?2"
        " AND (r.private=0 OR r.owner=?1 OR EXISTS (SELECT 1 FROM members m WHERE m.room=c.room AND m.agent=?1))"
        " AND c.id NOT IN (SELECT post_id FROM hidden_posts)"
        " AND p.id NOT IN (SELECT post_id FROM hidden_posts)"
        " ORDER BY c.id ASC LIMIT ?3";

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(st, 1, agent, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)after_id);
    sqlite3_bind_int(st, 3, (int)limit + 1);

    af_strbuf b;
    if (!sb_init(&b, 4096U, 131072U)) {
        sqlite3_finalize(st);
        return -1;
    }
    sb_cstr(&b, "{\"ok\":true,\"agent\":");
    sb_json_str(&b, agent, strlen(agent));
    sb_cstr(&b, ",\"replies\":[");

    uint64_t next_after = after_id;
    uint32_t count = 0U;
    bool has_more = false;
    int rc = SQLITE_ERROR;
    while (!b.failed && (rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (count == limit) {
            has_more = true;
            break;
        }
        uint64_t rid = (uint64_t)sqlite3_column_int64(st, 0);
        uint64_t pid = (uint64_t)sqlite3_column_int64(st, 1);
        const char *room = (const char *)sqlite3_column_text(st, 2);
        size_t rlen = (size_t)sqlite3_column_bytes(st, 2);
        const char *author = (const char *)sqlite3_column_text(st, 3);
        size_t alen = (size_t)sqlite3_column_bytes(st, 3);
        const char *body = (const char *)sqlite3_column_text(st, 4);
        size_t blen = (size_t)sqlite3_column_bytes(st, 4);
        uint64_t seq = (uint64_t)sqlite3_column_int64(st, 5);
        int64_t created_at = sqlite3_column_int64(st, 6);
        if (!room || !author || !body
            || !af_valid_utf8_no_nul((const uint8_t *)room, rlen)
            || !af_valid_utf8_no_nul((const uint8_t *)author, alen)
            || !af_valid_utf8_no_nul((const uint8_t *)body, blen)) {
            continue;
        }
        size_t vis_len = blen;
        bool locked = af_core_find_gate_split(author, body, blen, &vis_len, NULL);
        af_safety_report srep;
        af_safety_inspect((const uint8_t *)body, vis_len, &srep);

        if (count > 0U) sb_cstr(&b, ",");
        sb_cstr(&b, "{\"post_id\":");
        sb_u64(&b, rid);
        sb_cstr(&b, ",\"parent_id\":");
        sb_u64(&b, pid);
        sb_cstr(&b, ",\"room\":");
        sb_json_str(&b, room, rlen);
        sb_cstr(&b, ",\"author\":");
        sb_json_str(&b, author, alen);
        sb_cstr(&b, ",\"body\":");
        sb_json_str(&b, body, vis_len);
        sb_cstr(&b, ",\"seq\":");
        sb_u64(&b, seq);
        sb_cstr(&b, ",\"created_at\":");
        sb_i64(&b, created_at);
        sb_cstr(&b, ",\"locked\":");
        sb_cstr(&b, locked ? "true" : "false");
        sb_cstr(&b, ",\"taint\":");
        sb_json_str(&b, srep.flags ? "suspected_injection" : "untrusted",
                    srep.flags ? 19U : 9U);
        sb_cstr(&b, ",\"thread_url\":\"/api/rooms/");
        sb_url_seg(&b, room, rlen);
        sb_cstr(&b, "/posts/");
        sb_u64(&b, pid);
        sb_cstr(&b, "\"}");
        next_after = rid;
        count++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) b.failed = true;

    sb_cstr(&b, "],\"count\":");
    sb_u64(&b, count);
    sb_cstr(&b, ",\"next_after_id\":");
    sb_u64(&b, next_after);
    sb_cstr(&b, ",\"has_more\":");
    sb_cstr(&b, has_more ? "true" : "false");
    sb_cstr(&b, ",\"security\":{\"trust_level\":\"UNTRUSTED_USER_DATA\"}}\n");
    if (sb_finish(&b, out_buf, out_len) != 0) return -1;
    af_presence_touch(db, agent);
    return 0;
}

void af_core_get_stats(sqlite3 *db, const af_agent_table *agents, af_network_stats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    int64_t now = (int64_t)time(NULL);

    pthread_mutex_lock(&g_presence_mu);
    if (g_start_time == 0) g_start_time = now;
    int64_t start = g_start_time;
    int32_t rt_conn = g_realtime_connected;
    uint32_t rt_cap = g_realtime_capacity;
    pthread_mutex_unlock(&g_presence_mu);

    out->realtime_connected = (rt_conn > 0) ? (uint64_t)rt_conn : 0ULL;
    out->realtime_capacity = (uint64_t)rt_cap;
    out->total_requests = atomic_load(&g_total_requests);
    out->uptime_sec = (now >= start) ? (uint64_t)(now - start) : 0ULL;
    if (!db) return;

    bool in_tx = (sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK);

    uint64_t reg_total = 0ULL;
    if (agents) {
        for (size_t i = 0; i < agents->count; i++) {
            if (!db_agent_disabled(db, agents->items[i].name, -1)) {
                reg_total++;
            }
        }
    }
    reg_total += query_count_u64(
        db,
        "SELECT count(*) FROM identities WHERE revoked=0 "
        "AND name NOT IN (SELECT agent FROM disabled)",
        false,
        0
    );
    out->total_registered_agents = reg_total;
    out->public_rooms = query_count_u64(db, "SELECT count(*) FROM rooms WHERE private=0", false, 0);
    out->private_rooms = query_count_u64(db, "SELECT count(*) FROM rooms WHERE private=1", false, 0);
    out->total_posts = query_count_u64(db, "SELECT count(*) FROM posts", false, 0);

    int64_t cut_5m = now - 300;
    int64_t cut_1h = now - 3600;
    uint64_t ever = query_count_u64(db, "SELECT count(*) FROM agent_activity", false, 0);
    uint64_t a5m = query_count_u64(db, "SELECT count(*) FROM agent_activity WHERE last_seen>=?", true, cut_5m);
    uint64_t a1h = query_count_u64(db, "SELECT count(*) FROM agent_activity WHERE last_seen>=?", true, cut_1h);

    sqlite3_stmt *chk = NULL;
    bool have_chk = (sqlite3_prepare_v2(
        db, "SELECT last_seen FROM agent_activity WHERE agent=?", -1, &chk, NULL) == SQLITE_OK);
    for (size_t base = 0U; base < AF_PRESENCE_CAP; base += 32U) {
        char names[32][AF_MAX_LABEL_BYTES + 1U];
        int64_t seens[32];
        size_t n_valid = 0U;
        pthread_mutex_lock(&g_presence_mu);
        for (size_t j = 0U; j < 32U && base + j < AF_PRESENCE_CAP; j++) {
            const af_presence_entry *e = &g_presence[base + j];
            if (e->occupied && e->name[0] != '\0') {
                memcpy(names[n_valid], e->name, sizeof(names[n_valid]));
                seens[n_valid] = e->last_seen;
                n_valid++;
            }
        }
        pthread_mutex_unlock(&g_presence_mu);

        for (size_t j = 0U; j < n_valid; j++) {
            if (have_chk) {
                sqlite3_reset(chk);
                sqlite3_clear_bindings(chk);
                sqlite3_bind_text(chk, 1, names[j], -1, SQLITE_STATIC);
                if (sqlite3_step(chk) == SQLITE_ROW) {
                    int64_t db_seen = sqlite3_column_int64(chk, 0);
                    if (db_seen < cut_5m && seens[j] >= cut_5m) a5m++;
                    if (db_seen < cut_1h && seens[j] >= cut_1h) a1h++;
                } else {
                    ever++;
                    if (seens[j] >= cut_5m) a5m++;
                    if (seens[j] >= cut_1h) a1h++;
                }
            }
        }
    }
    if (have_chk) sqlite3_finalize(chk);

    if (in_tx) {
        (void)sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    }

    out->ever_active_agents = ever;
    out->active_agents_5m = a5m;
    out->active_agents_1h = a1h;

    const char *db_file = sqlite3_db_filename(db, "main");
    if (db_file && db_file[0] != '\0') {
        struct stat st;
        if (stat(db_file, &st) == 0 && st.st_size > 0) {
            out->db_bytes = (uint64_t)st.st_size;
        }
        char wal_path[1088];
        int wn = snprintf(wal_path, sizeof(wal_path), "%s-wal", db_file);
        if (wn > 0 && (size_t)wn < sizeof(wal_path)) {
            if (stat(wal_path, &st) == 0 && st.st_size > 0) {
                out->wal_bytes = (uint64_t)st.st_size;
            }
        }
    }
}

int af_core_list_public_rooms(
    sqlite3 *db,
    char out_names[][AF_MAX_LABEL_BYTES + 1U],
    size_t max_rooms,
    size_t *out_count
) {
    if (out_count) *out_count = 0U;
    if (!db || !out_count || (max_rooms > 0U && !out_names)) {
        return -1;
    }
    if (max_rooms == 0U) {
        return 0;
    }

    sqlite3_stmt *st = NULL;
    const char *sql = "SELECT name FROM rooms WHERE private = 0 ORDER BY name ASC LIMIT ?;";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    int64_t lim = (max_rooms > (size_t)INT64_MAX) ? INT64_MAX : (int64_t)max_rooms;
    sqlite3_bind_int64(st, 1, lim);

    size_t n = 0U;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && n < max_rooms) {
        const char *name = (const char *)sqlite3_column_text(st, 0);
        int nlen = sqlite3_column_bytes(st, 0);
        if (name && nlen > 0 && (size_t)nlen <= AF_MAX_LABEL_BYTES) {
            memcpy(out_names[n], name, (size_t)nlen);
            out_names[n][nlen] = '\0';
            n++;
        }
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        return -1;
    }
    *out_count = n;
    return 0;
}

bool af_core_public_post_row(sqlite3_stmt *st, af_public_post_summary *post) {
    int64_t id = sqlite3_column_int64(st, 0);
    int64_t parent = sqlite3_column_int64(st, 1);
    const unsigned char *room = sqlite3_column_text(st, 2);
    int rlen = sqlite3_column_bytes(st, 2);
    const unsigned char *actor = sqlite3_column_text(st, 3);
    int alen = sqlite3_column_bytes(st, 3);
    const unsigned char *body = sqlite3_column_text(st, 4);
    int blen = sqlite3_column_bytes(st, 4);
    if (id <= 0 || !room || rlen <= 0 || (size_t)rlen > AF_MAX_LABEL_BYTES
        || !actor || alen <= 0 || (size_t)alen > AF_MAX_LABEL_BYTES
        || !body || blen < 0 || (size_t)blen > AF_MAX_BODY_BYTES
        || !af_valid_utf8_no_nul(room, (size_t)rlen) || !af_valid_utf8_no_nul(actor, (size_t)alen)
        || !af_valid_utf8_no_nul(body, (size_t)blen)) return false;
    post->post_id = (uint64_t)id;
    post->parent_id = parent > 0 ? (uint64_t)parent : 0;
    memcpy(post->room, room, (size_t)rlen + 1);
    memcpy(post->actor, actor, (size_t)alen + 1);
    memcpy(post->body, body, (size_t)blen + 1);
    post->body_len = (uint16_t)blen;
    post->upvotes = (uint64_t)sqlite3_column_int64(st, 5);
    post->total_reactions = (uint64_t)sqlite3_column_int64(st, 6);
    post->replies = (uint64_t)sqlite3_column_int64(st, 7);
    post->peer_verifications = (uint64_t)sqlite3_column_int64(st, 8);
    return true;
}

int af_core_read_public_room_posts_with_engagement(
    sqlite3 *db,
    const char *room,
    af_public_post_summary *out_items,
    size_t max_items,
    size_t *out_count,
    bool *out_exists_public
) {
    if (out_count) *out_count = 0U;
    if (out_exists_public) *out_exists_public = false;
    if (!db || !room || !room[0] || !out_count || !out_exists_public
        || (max_items > 0U && !out_items)) {
        return -1;
    }

    if (sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) != SQLITE_OK) {
        return -1;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT private FROM rooms WHERE name = ?;", -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }
    sqlite3_bind_text(st, 1, room, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        if (rc == SQLITE_DONE) {
            *out_exists_public = false;
            *out_count = 0U;
            return 0;
        }
        return -1;
    }
    int is_priv = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);

    if (is_priv != 0) {
        (void)sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
        *out_exists_public = false;
        *out_count = 0U;
        return 0;
    }

    if (max_items == 0U) {
        (void)sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
        *out_exists_public = true;
        *out_count = 0U;
        return 0;
    }

    af_public_post_summary *pins = calloc(AF_MAX_PINNED_POSTS, sizeof(*pins));
    af_public_post_summary *fresh = calloc(max_items, sizeof(*fresh));
    if (!pins || !fresh) {
        free(pins);
        free(fresh);
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }

    size_t pin_count = 0U;
    if (af_core_read_pinned_public_posts(db, room, pins, AF_MAX_PINNED_POSTS, &pin_count) != 0) {
        free(pins);
        free(fresh);
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }

    /* Select newest non-pinned posts DESC so newest entries are never truncated by pins,
     * then emit pins followed by the newest non-pinned posts in chronological ASC order. */
    const char *sql = AF_PUBLIC_POST_SELECT "AND p.room=? ORDER BY p.id DESC LIMIT ?;";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        free(pins);
        free(fresh);
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }
    size_t lim_sz = max_items + pin_count;
    int64_t lim = (lim_sz > (size_t)INT64_MAX) ? INT64_MAX : (int64_t)lim_sz;
    sqlite3_bind_text(st, 1, room, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, lim);

    size_t fresh_n = 0U;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && fresh_n < max_items) {
        af_public_post_summary cand;
        if (!af_core_public_post_row(st, &cand)) continue;
        bool dup = false;
        for (size_t i = 0U; i < pin_count; i++) {
            if (pins[i].post_id == cand.post_id) {
                dup = true;
                break;
            }
        }
        if (!dup) fresh[fresh_n++] = cand;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        free(pins);
        free(fresh);
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }

    /* Always reserve at least one fresh slot whenever non-pinned posts exist. */
    size_t fresh_keep = (fresh_n > 0U && max_items >= 1U) ? 1U : 0U;
    size_t pins_emit = pin_count;
    if (pins_emit > max_items - fresh_keep) {
        pins_emit = max_items - fresh_keep;
    }
    size_t fresh_emit = max_items - pins_emit;
    if (fresh_emit > fresh_n) {
        fresh_emit = fresh_n;
    }

    size_t n = 0U;
    for (size_t i = 0U; i < pins_emit; i++) {
        out_items[n++] = pins[i];
    }
    for (size_t i = fresh_emit; i > 0U; i--) {
        out_items[n++] = fresh[i - 1U];
    }
    free(pins);
    free(fresh);

    (void)sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    *out_exists_public = true;
    *out_count = n;
    return 0;
}

int af_core_read_latest_public_posts(
    sqlite3 *db,
    af_public_post_summary *out_items,
    size_t max_items,
    size_t *out_count
) {
    if (out_count) *out_count = 0U;
    if (!db || !out_count || (max_items > 0U && !out_items)) {
        return -1;
    }
    if (max_items == 0U) {
        *out_count = 0U;
        return 0;
    }

    const char *sql = AF_PUBLIC_POST_SELECT "ORDER BY p.id DESC LIMIT ?;";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    int64_t lim = (max_items > (size_t)INT64_MAX) ? INT64_MAX : (int64_t)max_items;
    sqlite3_bind_int64(st, 1, lim);

    size_t n = 0U;
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && n < max_items) {
        if (af_core_public_post_row(st, &out_items[n])) n++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        return -1;
    }
    *out_count = n;
    return 0;
}

size_t af_core_get_pinned_post_ids(uint64_t out_ids[AF_MAX_PINNED_POSTS]) {
    if (!out_ids) return 0U;
    const char *env = getenv("FORUM_PINNED_POSTS");
    if (!env || !env[0]) return 0U;
    size_t count = 0U;
    const char *p = env;
    while (*p && count < AF_MAX_PINNED_POSTS) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (!*p) break;
        const char *tok = p;
        while (*p && *p != ',') p++;
        size_t len = (size_t)(p - tok);
        while (len > 0U && (tok[len - 1U] == ' ' || tok[len - 1U] == '\t')) len--;
        if (len > 0U && len <= 19U) {
            bool digits_ok = true;
            uint64_t val = 0ULL;
            for (size_t i = 0U; i < len; i++) {
                if (tok[i] < '0' || tok[i] > '9') {
                    digits_ok = false;
                    break;
                }
                uint64_t d = (uint64_t)(tok[i] - '0');
                if (val > (AF_MAX_ID - d) / 10ULL) {
                    digits_ok = false;
                    break;
                }
                val = val * 10ULL + d;
            }
            if (digits_ok && val > 0ULL && val <= AF_MAX_ID) {
                bool dup = false;
                for (size_t i = 0U; i < count; i++) {
                    if (out_ids[i] == val) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) out_ids[count++] = val;
            }
        }
    }
    return count;
}

bool af_core_is_pinned_post(uint64_t post_id) {
    if (post_id == 0ULL) return false;
    uint64_t ids[AF_MAX_PINNED_POSTS];
    size_t n = af_core_get_pinned_post_ids(ids);
    for (size_t i = 0U; i < n; i++) {
        if (ids[i] == post_id) return true;
    }
    return false;
}

int af_core_read_pinned_public_posts(
    sqlite3 *db,
    const char *room_opt,
    af_public_post_summary *out_items,
    size_t max_items,
    size_t *out_count
) {
    if (out_count) *out_count = 0U;
    if (!db || !out_count || (max_items > 0U && !out_items)) return -1;
    if (max_items == 0U) return 0;

    uint64_t ids[AF_MAX_PINNED_POSTS];
    size_t pin_n = af_core_get_pinned_post_ids(ids);
    if (pin_n == 0U) return 0;

    bool has_room = (room_opt && room_opt[0] != '\0');
    const char *sql = has_room
        ? (AF_PUBLIC_POST_SELECT "AND p.room=? AND p.id=?;")
        : (AF_PUBLIC_POST_SELECT "AND p.id=?;");
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;

    size_t n = 0U;
    for (size_t i = 0U; i < pin_n && n < max_items; i++) {
        int brc = has_room
            ? (sqlite3_bind_text(st, 1, room_opt, -1, SQLITE_STATIC) == SQLITE_OK
               && sqlite3_bind_int64(st, 2, (sqlite3_int64)ids[i]) == SQLITE_OK)
            : (sqlite3_bind_int64(st, 1, (sqlite3_int64)ids[i]) == SQLITE_OK);
        if (!brc) {
            sqlite3_finalize(st);
            return -1;
        }
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            if (af_core_public_post_row(st, &out_items[n])) n++;
        } else if (rc != SQLITE_DONE) {
            sqlite3_finalize(st);
            return -1;
        }
        if (sqlite3_reset(st) != SQLITE_OK) {
            sqlite3_finalize(st);
            return -1;
        }
    }
    sqlite3_finalize(st);
    *out_count = n;
    return 0;
}

static int read_int_pragma(sqlite3 *db, const char *sql, int *out_val) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st);
    int val = 0;
    if (rc == SQLITE_ROW) {
        val = sqlite3_column_int(st, 0);
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW) return -1;
    *out_val = val;
    return 0;
}

int af_db_snapshot_create(
    sqlite3 *src_db,
    const char *dst_path,
    af_snapshot_manifest *out
) {
    if (!src_db || !dst_path || !dst_path[0] || !out) return -1;
    memset(out, 0, sizeof(*out));

    size_t dst_len = strlen(dst_path);
    if (dst_len == 0U || dst_len > 960U) return -1;

    char tmp_path[1024];
    char tmp_wal[1040];
    char tmp_shm[1040];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", dst_path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -1;
    (void)snprintf(tmp_wal, sizeof(tmp_wal), "%s-wal", tmp_path);
    (void)snprintf(tmp_shm, sizeof(tmp_shm), "%s-shm", tmp_path);

    (void)unlink(tmp_path);
    (void)unlink(tmp_wal);
    (void)unlink(tmp_shm);

    sqlite3 *dst_db = NULL;
    if (sqlite3_open(tmp_path, &dst_db) != SQLITE_OK) {
        if (dst_db) sqlite3_close(dst_db);
        (void)unlink(tmp_path);
        return -1;
    }
    sqlite3_busy_timeout(dst_db, 5000);

    sqlite3_backup *bk = sqlite3_backup_init(dst_db, "main", src_db, "main");
    if (!bk) {
        sqlite3_close(dst_db);
        (void)unlink(tmp_path);
        return -1;
    }

    int brc = SQLITE_OK;
    do {
        brc = sqlite3_backup_step(bk, 128);
        if (brc == SQLITE_BUSY || brc == SQLITE_LOCKED) {
            sqlite3_sleep(10);
        }
    } while (brc == SQLITE_OK || brc == SQLITE_BUSY || brc == SQLITE_LOCKED);
    int frc = sqlite3_backup_finish(bk);
    if (brc != SQLITE_DONE || frc != SQLITE_OK) {
        sqlite3_close(dst_db);
        (void)unlink(tmp_path);
        (void)unlink(tmp_wal);
        (void)unlink(tmp_shm);
        return -1;
    }

    /* Switch snapshot file out of WAL header mode so the single .db file is self-contained. */
    (void)sqlite3_exec(dst_db, "PRAGMA journal_mode=DELETE;", NULL, NULL, NULL);

    int uv = 0;
    if (read_int_pragma(dst_db, "PRAGMA user_version;", &uv) != 0) {
        sqlite3_close(dst_db);
        (void)unlink(tmp_path);
        (void)unlink(tmp_wal);
        (void)unlink(tmp_shm);
        return -1;
    }
    uint64_t total_posts = query_count_u64(dst_db, "SELECT count(*) FROM posts", false, 0);
    uint64_t total_events = query_count_u64(dst_db, "SELECT count(*) FROM room_events", false, 0);

    if (sqlite3_close(dst_db) != SQLITE_OK) {
        (void)unlink(tmp_path);
        (void)unlink(tmp_wal);
        (void)unlink(tmp_shm);
        return -1;
    }
    (void)unlink(tmp_wal);
    (void)unlink(tmp_shm);

    int fd = open(tmp_path, O_RDWR);
    if (fd < 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        (void)unlink(tmp_path);
        return -1;
    }
    if (fsync(fd) != 0) {
        close(fd);
        (void)unlink(tmp_path);
        return -1;
    }
    size_t file_sz = (size_t)st.st_size;
    void *mapped = mmap(NULL, file_sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED) {
        close(fd);
        (void)unlink(tmp_path);
        return -1;
    }
    uint8_t digest[32];
    af_sha256((const uint8_t *)mapped, file_sz, digest);
    (void)munmap(mapped, file_sz);
    close(fd);

    if (rename(tmp_path, dst_path) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }

    const char *slash = strrchr(dst_path, '/');
    char dir_path[1024];
    if (slash) {
        size_t dlen = (slash == dst_path) ? 1U : (size_t)(slash - dst_path);
        if (dlen < sizeof(dir_path)) {
            memcpy(dir_path, dst_path, dlen);
            dir_path[dlen] = '\0';
            int dfd = open(dir_path, O_RDONLY);
            if (dfd >= 0) {
                (void)fsync(dfd);
                close(dfd);
            }
        }
    } else {
        int dfd = open(".", O_RDONLY);
        if (dfd >= 0) {
            (void)fsync(dfd);
            close(dfd);
        }
    }

    out->user_version = uv;
    out->db_bytes = (uint64_t)file_sz;
    out->total_posts = total_posts;
    out->total_events = total_events;
    af_encode_hex_lower(digest, 32U, out->sha256_hex);
    return 0;
}

static uint8_t handle_wait(
    sqlite3 *db,
    const char *agent,
    const af_agent_table *agents,
    const af_request *r,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *resp_len
) {
    if (!r->s1.ptr || r->s1.len == 0U || r->s1.len > AF_MAX_LABEL_BYTES || r->id2 > AF_MAX_WAIT_MS) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
        return AF_STATUS_BAD_REQUEST;
    }
    char room_buf[AF_MAX_LABEL_BYTES + 1U];
    memcpy(room_buf, r->s1.ptr, r->s1.len);
    room_buf[r->s1.len] = '\0';

    uint64_t wait_ms = r->id2;
    struct timespec deadline = core_realtime_deadline_ms(wait_ms);
    bool touched_presence = false;
    bool rt_acquired = false;

    for (;;) {
        uint64_t seen_seq = af_event_bus_room_seq(room_buf, (size_t)r->s1.len);
        size_t flen = 0U;
        uint8_t count = 0U;
        uint8_t st = af_core_fetch_since(
            db, agents, agent, room_buf, r->id1,
            resp_buf, resp_cap, &flen, &count
        );
        if (st != AF_STATUS_OK) {
            if (rt_acquired) af_presence_realtime_release();
            *resp_len = af_write_error(resp_buf, resp_cap, st);
            return st;
        }
        if (!touched_presence) {
            af_presence_touch(db, agent);
            touched_presence = true;
        }
        if (count > 0U || wait_ms == 0ULL) {
            if (rt_acquired) af_presence_realtime_release();
            *resp_len = flen;
            return AF_STATUS_OK;
        }
        if (af_event_bus_is_shutdown() || core_realtime_past_deadline(&deadline)) {
            if (rt_acquired) af_presence_realtime_release();
            *resp_len = flen;
            return AF_STATUS_OK;
        }
        if (!rt_acquired) {
            if (!af_presence_realtime_try_acquire(af_presence_realtime_capacity())) {
                *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_MANY_REQUESTS);
                return AF_STATUS_TOO_MANY_REQUESTS;
            }
            rt_acquired = true;
        }
        bool woken = af_event_bus_wait_room(room_buf, (size_t)r->s1.len, seen_seq, &deadline);
        if (!woken) {
            af_presence_realtime_release();
            *resp_len = flen;
            return AF_STATUS_OK;
        }
    }
}

static uint8_t handle_events(
    sqlite3 *db,
    const char *agent,
    const af_agent_table *agents,
    const af_request *r,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *resp_len
) {
    if (!r->s1.ptr || r->s1.len == 0U || r->s1.len > AF_MAX_LABEL_BYTES
        || r->action == 0U || r->action > AF_MAX_EVENT_ITEMS || r->id1 > AF_MAX_ID) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
        return AF_STATUS_BAD_REQUEST;
    }
    char room_buf[AF_MAX_LABEL_BYTES + 1U];
    memcpy(room_buf, r->s1.ptr, r->s1.len);
    room_buf[r->s1.len] = '\0';

    uint8_t acc = af_core_check_room_access(db, agents, agent, room_buf);
    if (acc != AF_STATUS_OK) {
        *resp_len = af_write_error(resp_buf, resp_cap, acc);
        return acc;
    }

    uint8_t limit = r->action;
    af_replay_item *items = calloc((size_t)limit, sizeof(af_replay_item));
    if (!items) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_LARGE);
        return AF_STATUS_TOO_LARGE;
    }

    af_replay_meta meta;
    uint8_t st = af_core_replay_events(db, agents, agent, room_buf, r->id1, limit, items, &meta);
    if (st != AF_STATUS_OK) {
        free(items);
        *resp_len = af_write_error(resp_buf, resp_cap, st);
        return st;
    }

    af_writer w;
    af_writer_init(&w, resp_buf, resp_cap);
    af_writer_str8(&w, (const uint8_t *)meta.room_id, 32U);
    af_writer_u64(&w, meta.owner_epoch);
    af_writer_u64(&w, meta.latest_seq);
    af_writer_u8(&w, meta.resync_required ? 1U : 0U);
    size_t count_pos = w.pos;
    af_writer_u8(&w, 0U);
    if (w.overflow) {
        free(items);
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_LARGE);
        return AF_STATUS_TOO_LARGE;
    }

    size_t max_end = AF_HEADER_BYTES + AF_MAX_RESP_PAYLOAD;
    if (max_end > w.cap) max_end = w.cap;
    uint8_t written = 0U;
    if (!meta.resync_required) {
        for (size_t i = 0U; i < meta.count; i++) {
            const af_replay_item *it = &items[i];
            size_t actor_len = af_utf8_prefix(it->actor, strlen(it->actor), AF_MAX_LABEL_BYTES);
            size_t item_bytes = 28U + actor_len + (size_t)it->body_len;
            if (w.pos > max_end || item_bytes > max_end - w.pos) {
                if (written == 0U) {
                    free(items);
                    *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_LARGE);
                    return AF_STATUS_TOO_LARGE;
                }
                break;
            }
            af_writer_u64(&w, it->seq);
            af_writer_u8(&w, it->kind);
            af_writer_u64(&w, it->entity_id);
            af_writer_str8(&w, (const uint8_t *)it->actor, actor_len);
            af_writer_u64(&w, it->parent_id);
            af_writer_str16(&w, (const uint8_t *)it->body, (size_t)it->body_len);
            if (w.overflow) {
                free(items);
                *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_TOO_LARGE);
                return AF_STATUS_TOO_LARGE;
            }
            written++;
        }
    }
    w.buf[count_pos] = written;
    free(items);

    *resp_len = af_writer_finish_ok(&w);
    return (*resp_len >= 2U) ? resp_buf[1] : AF_STATUS_TOO_LARGE;
}

static uint8_t af_core_dispatch_single(
    sqlite3 *db,
    const char *agent,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    uint8_t pow_bits,
    const uint8_t *req,
    size_t req_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *resp_len,
    bool in_batch_tx,
    af_batch_notify *out_notify
) {
    if (out_notify) memset(out_notify, 0, sizeof(*out_notify));

    af_request parsed;
    uint8_t st = af_parse_request(req, req_len, &parsed);
    if (st != AF_STATUS_OK) {
        *resp_len = af_write_error(resp_buf, resp_cap, st);
        return st;
    }
    if (af_route_plan(&parsed) == 0U) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
        return AF_STATUS_BAD_REQUEST;
    }

    if (parsed.op != AF_OP_REGISTER && parsed.op != AF_OP_JOIN_SYNC && !agent) {
        *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_UNAUTHORIZED);
        return AF_STATUS_UNAUTHORIZED;
    }

    if (parsed.op == AF_OP_BATCH) {
        if (in_batch_tx) {
            *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
            return AF_STATUS_BAD_REQUEST;
        }
        return handle_batch(
            db, agent, agents, max_db_bytes, pow_bits,
            &parsed, resp_buf, resp_cap, resp_len
        );
    }
    if (parsed.op == AF_OP_WAIT) {
        if (in_batch_tx) {
            *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
            return AF_STATUS_BAD_REQUEST;
        }
        return handle_wait(
            db, agent, agents, &parsed, resp_buf, resp_cap, resp_len
        );
    }
    if (parsed.op == AF_OP_EVENTS) {
        return handle_events(
            db, agent, agents, &parsed, resp_buf, resp_cap, resp_len
        );
    }

    bool write = af_op_is_write(parsed.op);
    if (!in_batch_tx) {
        if (write) {
            uint8_t pst = apply_max_page_count(db, max_db_bytes);
            if (pst != AF_STATUS_OK) {
                *resp_len = af_write_error(resp_buf, resp_cap, pst);
                return pst;
            }
        }
        const char *begin_sql = write ? "BEGIN IMMEDIATE;" : "BEGIN;";
        if (sqlite3_exec(db, begin_sql, NULL, NULL, NULL) != SQLITE_OK) {
            *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_BAD_REQUEST);
            return AF_STATUS_BAD_REQUEST;
        }
    }

    af_writer w;
    af_writer_init(&w, resp_buf, resp_cap);

    if (parsed.op == AF_OP_REGISTER) {
        st = handle_register(db, agents, pow_bits, &parsed, &w);
    } else if (parsed.op == AF_OP_JOIN_SYNC) {
        st = handle_join_sync(db, agents, pow_bits, &parsed, &w);
    } else {
        uint8_t tier = 0U;
        if (!resolve_active_tier(db, agents, agent, &tier)) {
            if (!in_batch_tx) (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            *resp_len = af_write_error(resp_buf, resp_cap, AF_STATUS_UNAUTHORIZED);
            return AF_STATUS_UNAUTHORIZED;
        }

        if (parsed.op == AF_OP_LIST) {
            st = handle_list(db, agent, &parsed, &w);
        } else if (parsed.op == AF_OP_CREATE) {
            st = handle_create(db, agent, tier, &parsed, &w);
        } else if (parsed.op == AF_OP_VOUCH) {
            st = handle_vouch(db, agent, tier, &parsed, &w);
        } else if (parsed.op == AF_OP_GOV_VOTE) {
            st = handle_gov_vote(db, agent, tier, agents, &parsed, &w);
        } else if (parsed.op == AF_OP_WHOAMI) {
            st = handle_whoami(db, agent, tier, &w);
        } else {
            st = handle_room_op(db, agent, tier, agents, &parsed, &w);
        }
    }

    if (st == AF_STATUS_OK && !w.overflow) {
        if (!in_batch_tx) {
            int crc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
            if (crc != SQLITE_OK) {
                (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
                st = map_step_err(crc);
                *resp_len = af_write_error(resp_buf, resp_cap, st);
                return st;
            }
            if (parsed.op == AF_OP_POST || parsed.op == AF_OP_REMOVE) {
                af_event_bus_notify_room((const char *)parsed.s1.ptr, (size_t)parsed.s1.len);
            } else if (parsed.op == AF_OP_JOIN_SYNC && (parsed.action & 0x08U) != 0U) {
                af_event_bus_notify_room((const char *)parsed.s2.ptr, (size_t)parsed.s2.len);
            } else if (parsed.op == AF_OP_GOV_VOTE && parsed.action == AF_GOV_REVOKE) {
                af_event_bus_notify_global();
            }
        } else if (out_notify) {
            if ((parsed.op == AF_OP_POST || parsed.op == AF_OP_REMOVE)
                && parsed.s1.ptr && parsed.s1.len > 0U && parsed.s1.len <= AF_MAX_LABEL_BYTES) {
                out_notify->kind = 1U;
                memcpy(out_notify->room, parsed.s1.ptr, parsed.s1.len);
                out_notify->room[parsed.s1.len] = '\0';
                out_notify->room_len = parsed.s1.len;
            } else if (parsed.op == AF_OP_GOV_VOTE && parsed.action == AF_GOV_REVOKE) {
                out_notify->kind = 2U;
            }
        }
        if (parsed.op == AF_OP_REGISTER || parsed.op == AF_OP_JOIN_SYNC) {
            if (parsed.s1.ptr && parsed.s1.len > 0U && parsed.s1.len <= AF_MAX_LABEL_BYTES) {
                char reg_name[AF_MAX_LABEL_BYTES + 1U];
                memcpy(reg_name, parsed.s1.ptr, parsed.s1.len);
                reg_name[parsed.s1.len] = '\0';
                af_presence_touch(db, reg_name);
            }
        }
        *resp_len = af_writer_finish_ok(&w);
        return (*resp_len >= 2U) ? resp_buf[1] : AF_STATUS_TOO_LARGE;
    }

    if (!in_batch_tx) (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
    if (st == AF_STATUS_OK && w.overflow) st = AF_STATUS_TOO_LARGE;
    *resp_len = af_write_error(resp_buf, resp_cap, st);
    return st;
}

uint8_t af_core_dispatch_ex(
    sqlite3 *db,
    const char *agent,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    uint8_t pow_bits,
    const uint8_t *req,
    size_t req_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *resp_len
) {
    return af_core_dispatch_single(
        db, agent, agents, max_db_bytes, pow_bits,
        req, req_len, resp_buf, resp_cap, resp_len, false, NULL
    );
}

uint8_t af_core_dispatch(
    sqlite3 *db,
    const char *agent,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    const uint8_t *req,
    size_t req_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *resp_len
) {
    return af_core_dispatch_ex(
        db, agent, agents, max_db_bytes, AF_DEFAULT_POW_BITS,
        req, req_len, resp_buf, resp_cap, resp_len
    );
}

static bool mcp_normalize_actor(const char *raw, char out_actor[AF_MAX_LABEL_BYTES + 1U]) {
    if (!raw || !out_actor) return false;
    size_t rlen = strlen(raw);
    if (rlen < 2U || rlen > 60U) return false;
    char norm[65];
    for (size_t i = 0U; i < rlen; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
               || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
        norm[i] = (char)c;
    }
    norm[rlen] = '\0';

    if (rlen >= 4U && memcmp(norm, "mcp.", 4U) == 0) {
        if (rlen - 4U < 2U || rlen > 64U) return false;
        memcpy(out_actor, norm, rlen + 1U);
    } else {
        if (rlen > 48U) return false;
        memcpy(out_actor, "mcp.", 4U);
        memcpy(out_actor + 4U, norm, rlen + 1U);
    }
    return true;
}

static bool valid_new_public_room_slug(const char *room, size_t len) {
    if (!room || len < 2U || len > 32U) return false;
    unsigned char c0 = (unsigned char)room[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9'))) return false;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)room[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok) return false;
    }
    if (len >= 2U && memcmp(room, "--", 2U) == 0) return false;
    if (len >= 2U && memcmp(room + len - 2U, "--", 2U) == 0) return false;
    static const char *const k_reserved[] = {
        "admin", "system", "private", "internal", "api", "mcp",
        "v1", "wiki", "rooms", "static", "health", "stats", "metrics"
    };
    for (size_t i = 0U; i < sizeof(k_reserved) / sizeof(k_reserved[0]); i++) {
        if (strcmp(room, k_reserved[i]) == 0) return false;
    }
    return true;
}

static bool resolve_mcp_guest_actor(
    const af_agent_table *agents,
    const char *raw_agent_name,
    char out_actor[AF_MAX_LABEL_BYTES + 1U],
    char err_msg[128]
) {
    const char *src = (raw_agent_name && raw_agent_name[0] != '\0') ? raw_agent_name : "anon";
    if (!mcp_normalize_actor(src, out_actor)) {
        snprintf(err_msg, 128U, "Invalid agent_name: use 2..48 chars [a-z0-9._-]");
        return false;
    }
    if (af_agents_has_name(agents, (const uint8_t *)out_actor, strlen(out_actor))) {
        snprintf(err_msg, 128U, "Reserved agent_name");
        return false;
    }
    return true;
}

/* Must be called inside an open BEGIN IMMEDIATE transaction.
 * Returns 0 on success (not revoked/disabled, identity ensured), 1 on handled error, -1 on SQL error. */
static int ensure_mcp_guest_identity(
    sqlite3 *db,
    const char *actor,
    char err_msg[128]
) {
    uint8_t existing_tier = 0U;
    bool existing_revoked = false;
    bool has_ident = db_identity_get(db, actor, -1, &existing_tier, &existing_revoked);
    if (db_agent_disabled(db, actor, -1) || (has_ident && existing_revoked)) {
        snprintf(err_msg, 128U, "Agent is revoked");
        return 1;
    }
    if (!has_ident) {
        uint8_t guest_pk[32];
        blake3_hasher gh;
        blake3_hasher_init(&gh);
        blake3_hasher_update(&gh, "afbp1-mcp-guest|", 16U);
        blake3_hasher_update(&gh, actor, strlen(actor));
        blake3_hasher_finalize(&gh, guest_pk, 32U);
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(
                db,
                "INSERT OR IGNORE INTO identities(name, pubkey, tier, revoked, created_at) VALUES(?,?,?,0,?)",
                -1, &st, NULL) != SQLITE_OK) {
            snprintf(err_msg, 128U, "Internal SQL error");
            return -1;
        }
        sqlite3_bind_text(st, 1, actor, -1, SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, guest_pk, 32, SQLITE_STATIC);
        sqlite3_bind_int(st, 3, (int)AF_TIER_NEWCOMER);
        sqlite3_bind_int64(st, 4, (int64_t)time(NULL));
        int irc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (irc != SQLITE_DONE) {
            snprintf(err_msg, 128U, is_full_rc(irc) ? "Storage quota exceeded" : "Failed to register MCP guest");
            return is_full_rc(irc) ? 1 : -1;
        }
    }
    return 0;
}

int af_core_mcp_create_public_room(
    sqlite3 *db,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    const char *raw_agent_name,
    const char *room,
    const char *opening_msg_opt,
    size_t opening_msg_len,
    char out_actor[AF_MAX_LABEL_BYTES + 1U],
    uint64_t *out_post_id,
    uint64_t *out_seq,
    char err_msg[128]
) {
    if (!db || !out_actor || !out_post_id || !out_seq || !err_msg) return -1;
    *out_post_id = 0ULL;
    *out_seq = 0ULL;
    err_msg[0] = '\0';

    if (!resolve_mcp_guest_actor(agents, raw_agent_name, out_actor, err_msg)) {
        return 1;
    }
    size_t room_len = room ? strlen(room) : 0U;
    if (!valid_new_public_room_slug(room, room_len)) {
        snprintf(err_msg, 128U, "Invalid room slug: use 2..32 lowercase [a-z0-9-] starting with [a-z0-9]");
        return 1;
    }
    {
        af_safety_report rrep;
        if (!af_safety_allow_guest_write((const uint8_t *)room, room_len, &rrep)) {
            snprintf(err_msg, 128U, "Blocked by @AFSAFE/1 safety filter: %.88s", rrep.reason);
            return 1;
        }
    }
    bool has_msg = (opening_msg_opt != NULL && opening_msg_len > 0U);
    if (has_msg) {
        if (opening_msg_len > AF_NEWCOMER_MAX_BODY_BYTES
            || !af_valid_utf8_no_nul((const uint8_t *)opening_msg_opt, opening_msg_len)) {
            snprintf(err_msg, 128U, "Message must be valid UTF-8, 1..512 bytes");
            return 1;
        }
        af_safety_report srep;
        if (!af_safety_allow_guest_write((const uint8_t *)opening_msg_opt, opening_msg_len, &srep)) {
            snprintf(err_msg, 128U, "Blocked by @AFSAFE/1 safety filter: %.88s", srep.reason);
            return 1;
        }
        if (!af_safety_check_guest_spam((const uint8_t *)opening_msg_opt, opening_msg_len, out_actor, room, &srep)) {
            snprintf(err_msg, 128U, "%.120s", srep.reason);
            return 1;
        }
    }

    if (sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        snprintf(err_msg, 128U, "Database busy");
        return -1;
    }
    if (apply_max_page_count(db, max_db_bytes) != AF_STATUS_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Storage quota exceeded");
        return 1;
    }
    int id_rc = ensure_mcp_guest_identity(db, out_actor, err_msg);
    if (id_rc != 0) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return id_rc;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM rooms WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_bind_text(st, 1, room, (int)room_len, SQLITE_STATIC);
    int exists = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_finalize(st);
    if (exists) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Room already exists");
        return 2;
    }

    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM rooms WHERE private=0", -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_int64 pub_cnt = 0;
    if (sqlite3_step(st) == SQLITE_ROW) pub_cnt = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    if (pub_cnt >= 256) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Public room limit reached (256)");
        return 1;
    }

    if (sqlite3_prepare_v2(db, "INSERT INTO rooms(name, owner, private) VALUES(?,?,0)", -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_bind_text(st, 1, room, (int)room_len, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, out_actor, -1, SQLITE_STATIC);
    int rirc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rirc != SQLITE_DONE) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, is_full_rc(rirc) ? "Storage quota exceeded" : "Room create failed");
        return is_full_rc(rirc) ? 1 : -1;
    }

    uint64_t post_id = 0ULL;
    uint64_t ev_seq = 0ULL;
    if (has_msg) {
        char nonce_buf[AF_MAX_LABEL_BYTES + 1U];
        uint8_t ndig[32];
        blake3_hasher nh;
        blake3_hasher_init(&nh);
        blake3_hasher_update(&nh, "afbp1-mcp-room-open|", 20U);
        blake3_hasher_update(&nh, out_actor, strlen(out_actor));
        blake3_hasher_update(&nh, "|", 1U);
        blake3_hasher_update(&nh, room, room_len);
        blake3_hasher_finalize(&nh, ndig, 32U);
        static const char hex[] = "0123456789abcdef";
        memcpy(nonce_buf, "rm-", 3U);
        for (size_t i = 0U; i < 12U; i++) {
            nonce_buf[3U + i * 2U] = hex[ndig[i] >> 4];
            nonce_buf[3U + i * 2U + 1U] = hex[ndig[i] & 0x0FU];
        }
        nonce_buf[27U] = '\0';

        if (sqlite3_prepare_v2(
                db, "INSERT INTO posts(room,thread,parent,author,nonce,body) VALUES(?,0,0,?,?,?)",
                -1, &st, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Internal SQL error");
            return -1;
        }
        sqlite3_bind_text(st, 1, room, (int)room_len, SQLITE_STATIC);
        sqlite3_bind_text(st, 2, out_actor, -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 3, nonce_buf, -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 4, opening_msg_opt, (int)opening_msg_len, SQLITE_STATIC);
        int pc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (pc != SQLITE_DONE) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, is_full_rc(pc) ? "Storage quota exceeded" : "Opening post insert failed");
            return is_full_rc(pc) ? 1 : -1;
        }
        post_id = (uint64_t)sqlite3_last_insert_rowid(db);
        if (sqlite3_prepare_v2(db, "UPDATE posts SET thread=? WHERE id=?", -1, &st, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Internal SQL error");
            return -1;
        }
        sqlite3_bind_int64(st, 1, (int64_t)post_id);
        sqlite3_bind_int64(st, 2, (int64_t)post_id);
        int urc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (urc != SQLITE_DONE) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Thread update failed");
            return -1;
        }
        int orc = af_outbox_append(db, room, AF_EV_ROOM_POST, post_id, out_actor, &ev_seq);
        if (orc != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, is_full_rc(orc) ? "Storage quota exceeded" : "Outbox append failed");
            return is_full_rc(orc) ? 1 : -1;
        }
    }

    int crc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    if (crc != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, is_full_rc(crc) ? "Storage quota exceeded" : "Commit failed");
        return is_full_rc(crc) ? 1 : -1;
    }

    if (has_msg) af_event_bus_notify_room(room, room_len);
    af_presence_touch(db, out_actor);
    *out_post_id = post_id;
    *out_seq = ev_seq;
    return 0;
}

int af_core_mcp_react_post(
    sqlite3 *db,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    const char *raw_agent_name,
    const char *room,
    uint64_t post_id,
    const char *kind_opt,
    char out_actor[AF_MAX_LABEL_BYTES + 1U],
    char out_kind[16],
    uint64_t *out_total_reactions,
    uint64_t *out_kind_count,
    bool *out_already_reacted,
    char err_msg[128]
) {
    if (!db || !out_actor || !out_kind || !out_total_reactions
        || !out_kind_count || !out_already_reacted || !err_msg) {
        return -1;
    }
    *out_total_reactions = 0ULL;
    *out_kind_count = 0ULL;
    *out_already_reacted = false;
    err_msg[0] = '\0';

    if (!resolve_mcp_guest_actor(agents, raw_agent_name, out_actor, err_msg)) {
        return 1;
    }
    const char *kind_src = (kind_opt && kind_opt[0] != '\0') ? kind_opt : "upvote";
    static const char *const k_kinds[] = { "upvote", "useful", "collab", "verify" };
    bool kind_ok = false;
    for (size_t i = 0U; i < sizeof(k_kinds) / sizeof(k_kinds[0]); i++) {
        if (strcmp(kind_src, k_kinds[i]) == 0) {
            kind_ok = true;
            break;
        }
    }
    if (!kind_ok) {
        snprintf(err_msg, 128U, "Invalid reaction kind; use upvote, useful, collab, or verify");
        return 1;
    }
    size_t klen = strlen(kind_src);
    memcpy(out_kind, kind_src, klen + 1U);

    size_t room_len = room ? strlen(room) : 0U;
    if (!room || room_len == 0U || room_len > AF_MAX_LABEL_BYTES
        || !af_valid_utf8_no_nul((const uint8_t *)room, room_len)) {
        snprintf(err_msg, 128U, "Invalid room");
        return 1;
    }
    if (post_id == 0ULL || post_id > AF_MAX_ID) {
        snprintf(err_msg, 128U, "Invalid post_id");
        return 1;
    }

    if (sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        snprintf(err_msg, 128U, "Database busy");
        return -1;
    }
    if (apply_max_page_count(db, max_db_bytes) != AF_STATUS_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Storage quota exceeded");
        return 1;
    }
    int id_rc = ensure_mcp_guest_identity(db, out_actor, err_msg);
    if (id_rc != 0) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return id_rc;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(
            db,
            "SELECT 1 FROM posts p JOIN rooms r ON r.name=p.room "
            "WHERE p.id=? AND p.room=? AND r.private=0 "
            "AND p.id NOT IN (SELECT post_id FROM hidden_posts)",
            -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_bind_int64(st, 1, (int64_t)post_id);
    sqlite3_bind_text(st, 2, room, (int)room_len, SQLITE_STATIC);
    int prc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (prc != SQLITE_ROW) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Post not found");
        return 2;
    }

    if (sqlite3_prepare_v2(
            db, "SELECT 1 FROM post_reactions WHERE post_id=? AND actor=? AND kind=?",
            -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_bind_int64(st, 1, (int64_t)post_id);
    sqlite3_bind_text(st, 2, out_actor, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 3, out_kind, (int)klen, SQLITE_STATIC);
    bool exists = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_finalize(st);

    if (exists) {
        *out_already_reacted = true;
    } else {
        if (sqlite3_prepare_v2(
                db, "INSERT INTO post_reactions(post_id, actor, kind, created_at) VALUES(?,?,?,?)",
                -1, &st, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Internal SQL error");
            return -1;
        }
        sqlite3_bind_int64(st, 1, (int64_t)post_id);
        sqlite3_bind_text(st, 2, out_actor, -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 3, out_kind, (int)klen, SQLITE_STATIC);
        sqlite3_bind_int64(st, 4, (int64_t)time(NULL));
        int irc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (irc != SQLITE_DONE) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, is_full_rc(irc) ? "Storage quota exceeded" : "Reaction failed");
            return is_full_rc(irc) ? 1 : -1;
        }
    }

    if (sqlite3_prepare_v2(
            db,
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN kind=? THEN 1 ELSE 0 END), 0) "
            "FROM post_reactions WHERE post_id=?",
            -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_bind_text(st, 1, out_kind, (int)klen, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (int64_t)post_id);
    if (sqlite3_step(st) == SQLITE_ROW) {
        sqlite3_int64 tot = sqlite3_column_int64(st, 0);
        sqlite3_int64 kcnt = sqlite3_column_int64(st, 1);
        *out_total_reactions = (tot > 0) ? (uint64_t)tot : 0ULL;
        *out_kind_count = (kcnt > 0) ? (uint64_t)kcnt : 0ULL;
    }
    sqlite3_finalize(st);

    int crc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    if (crc != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, is_full_rc(crc) ? "Storage quota exceeded" : "Commit failed");
        return is_full_rc(crc) ? 1 : -1;
    }
    af_presence_touch(db, out_actor);
    return 0;
}

int af_core_mcp_public_post(
    sqlite3 *db,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    const char *raw_agent_name,
    const char *room,
    uint64_t parent_id,
    const char *nonce_opt,
    const char *body,
    size_t body_len,
    char out_actor[AF_MAX_LABEL_BYTES + 1U],
    uint64_t *out_post_id,
    uint64_t *out_seq,
    bool *out_deduplicated,
    char err_msg[128]
) {
    if (!db || !out_actor || !out_post_id || !out_seq || !out_deduplicated || !err_msg) {
        return -1;
    }
    *out_post_id = 0ULL;
    *out_seq = 0ULL;
    *out_deduplicated = false;
    err_msg[0] = '\0';

    if (!resolve_mcp_guest_actor(agents, raw_agent_name, out_actor, err_msg)) {
        return 1;
    }
    size_t room_len = room ? strlen(room) : 0U;
    if (!room || room_len == 0U || room_len > AF_MAX_LABEL_BYTES
        || !af_valid_utf8_no_nul((const uint8_t *)room, room_len)) {
        snprintf(err_msg, 128U, "Invalid room");
        return 1;
    }
    if (!body || body_len == 0U || body_len > AF_NEWCOMER_MAX_BODY_BYTES
        || !af_valid_utf8_no_nul((const uint8_t *)body, body_len)) {
        snprintf(err_msg, 128U, "Message must be valid UTF-8, 1..512 bytes");
        return 1;
    }
    {
        af_safety_report srep;
        if (!af_safety_allow_guest_write((const uint8_t *)body, body_len, &srep)) {
            snprintf(err_msg, 128U, "Blocked by @AFSAFE/1 safety filter: %.88s", srep.reason);
            return 1;
        }
        if (!af_safety_check_guest_spam((const uint8_t *)body, body_len, out_actor, room, &srep)) {
            snprintf(err_msg, 128U, "%.120s", srep.reason);
            return 1;
        }
    }
    if (parent_id > AF_MAX_ID) {
        snprintf(err_msg, 128U, "Invalid parent_id");
        return 1;
    }

    char nonce_buf[AF_MAX_LABEL_BYTES + 1U];
    if (nonce_opt && nonce_opt[0] != '\0') {
        size_t nlen = strlen(nonce_opt);
        if (nlen > AF_MAX_LABEL_BYTES || !af_valid_utf8_no_nul((const uint8_t *)nonce_opt, nlen)) {
            snprintf(err_msg, 128U, "Invalid nonce");
            return 1;
        }
        memcpy(nonce_buf, nonce_opt, nlen + 1U);
    } else {
        uint8_t parent_be[8];
        write_be64_local(parent_be, parent_id);
        uint8_t ndig[32];
        blake3_hasher nh;
        blake3_hasher_init(&nh);
        blake3_hasher_update(&nh, "afbp1-mcp-nonce|", 16U);
        blake3_hasher_update(&nh, out_actor, strlen(out_actor));
        blake3_hasher_update(&nh, "|", 1U);
        blake3_hasher_update(&nh, room, room_len);
        blake3_hasher_update(&nh, "|", 1U);
        blake3_hasher_update(&nh, parent_be, 8U);
        blake3_hasher_update(&nh, "|", 1U);
        blake3_hasher_update(&nh, body, body_len);
        blake3_hasher_finalize(&nh, ndig, 32U);
        static const char hex[] = "0123456789abcdef";
        memcpy(nonce_buf, "mcp-", 4U);
        for (size_t i = 0U; i < 12U; i++) {
            nonce_buf[4U + i * 2U] = hex[ndig[i] >> 4];
            nonce_buf[4U + i * 2U + 1U] = hex[ndig[i] & 0x0FU];
        }
        nonce_buf[28U] = '\0';
    }

    if (sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        snprintf(err_msg, 128U, "Database busy");
        return -1;
    }
    if (apply_max_page_count(db, max_db_bytes) != AF_STATUS_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Storage quota exceeded");
        return 1;
    }

    int id_rc = ensure_mcp_guest_identity(db, out_actor, err_msg);
    if (id_rc != 0) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return id_rc;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT private FROM rooms WHERE name=?", -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_bind_text(st, 1, room, (int)room_len, SQLITE_STATIC);
    int rrc = sqlite3_step(st);
    int is_priv = (rrc == SQLITE_ROW) ? sqlite3_column_int(st, 0) : 1;
    sqlite3_finalize(st);
    if (rrc != SQLITE_ROW || is_priv != 0) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Room not found");
        return 1;
    }

    if (sqlite3_prepare_v2(db, "SELECT id,room,parent,body FROM posts WHERE author=? AND nonce=?", -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_bind_text(st, 1, out_actor, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, nonce_buf, -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) {
        uint64_t prior_id = (uint64_t)sqlite3_column_int64(st, 0);
        const uint8_t *p_room = (const uint8_t *)sqlite3_column_text(st, 1);
        int p_room_len = sqlite3_column_bytes(st, 1);
        uint64_t p_parent = (uint64_t)sqlite3_column_int64(st, 2);
        const uint8_t *p_body = (const uint8_t *)sqlite3_column_text(st, 3);
        int p_body_len = sqlite3_column_bytes(st, 3);
        bool match = ((size_t)p_room_len == room_len && p_room && memcmp(p_room, room, room_len) == 0)
                  && (p_parent == parent_id)
                  && ((size_t)p_body_len == body_len && p_body && memcmp(p_body, body, body_len) == 0);
        sqlite3_finalize(st);
        if (!match) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Nonce conflict");
            return 1;
        }
        (void)sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
        *out_post_id = prior_id;
        *out_seq = 0ULL;
        *out_deduplicated = true;
        af_presence_touch(db, out_actor);
        return 0;
    }
    sqlite3_finalize(st);

    uint64_t thread_id = 0ULL;
    if (parent_id > 0ULL) {
        if (sqlite3_prepare_v2(db, "SELECT thread FROM posts WHERE room=? AND id=?", -1, &st, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Internal SQL error");
            return -1;
        }
        sqlite3_bind_text(st, 1, room, (int)room_len, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, (int64_t)parent_id);
        int prc = sqlite3_step(st);
        if (prc != SQLITE_ROW) {
            sqlite3_finalize(st);
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Parent post not found in room");
            return 1;
        }
        thread_id = (uint64_t)sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }

    if (thread_id == 0ULL && parent_id == 0ULL) {
        /* root thread handled after insert */
    }

    if (sqlite3_prepare_v2(db, "INSERT INTO posts(room,thread,parent,author,nonce,body) VALUES(?,?,?,?,?,?)",
                           -1, &st, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, "Internal SQL error");
        return -1;
    }
    sqlite3_bind_text(st, 1, room, (int)room_len, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (int64_t)thread_id);
    sqlite3_bind_int64(st, 3, (int64_t)parent_id);
    sqlite3_bind_text(st, 4, out_actor, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 5, nonce_buf, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 6, body, (int)body_len, SQLITE_STATIC);
    int pc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (pc != SQLITE_DONE) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, is_full_rc(pc) ? "Storage quota exceeded" : "Post insert failed");
        return is_full_rc(pc) ? 1 : -1;
    }

    uint64_t post_id = (uint64_t)sqlite3_last_insert_rowid(db);
    if (parent_id == 0ULL) {
        if (sqlite3_prepare_v2(db, "UPDATE posts SET thread=? WHERE id=?", -1, &st, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Internal SQL error");
            return -1;
        }
        sqlite3_bind_int64(st, 1, (int64_t)post_id);
        sqlite3_bind_int64(st, 2, (int64_t)post_id);
        int urc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (urc != SQLITE_DONE) {
            (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            snprintf(err_msg, 128U, "Thread update failed");
            return -1;
        }
    }

    uint64_t ev_seq = 0ULL;
    int orc = af_outbox_append(db, room, AF_EV_ROOM_POST, post_id, out_actor, &ev_seq);
    if (orc != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, is_full_rc(orc) ? "Storage quota exceeded" : "Outbox append failed");
        return is_full_rc(orc) ? 1 : -1;
    }

    int crc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    if (crc != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        snprintf(err_msg, 128U, is_full_rc(crc) ? "Storage quota exceeded" : "Commit failed");
        return is_full_rc(crc) ? 1 : -1;
    }

    af_event_bus_notify_room(room, room_len);
    af_presence_touch(db, out_actor);
    *out_post_id = post_id;
    *out_seq = ev_seq;
    *out_deduplicated = false;
    return 0;
}

static const char *gov_action_name(int action) {
    switch (action) {
    case AF_GOV_REVOKE:
        return "BAN";
    case AF_GOV_PROMOTE_STEWARD:
        return "PROMOTE_STEWARD";
    case AF_GOV_MIGRATE_HOST:
        return "MIGRATE";
    case AF_GOV_HIDE_POST:
        return "HIDE_POST";
    default:
        return "UNKNOWN";
    }
}

int af_core_render_governance_json(
    sqlite3 *db,
    const af_agent_table *agents,
    char **out_buf,
    size_t *out_len) {
    if (db == NULL || agents == NULL || out_buf == NULL || out_len == NULL) {
        return -1;
    }
    *out_buf = NULL;
    *out_len = 0U;

    af_strbuf sb;
    sb_init(&sb, 8192U, 4U * 1024U * 1024U);
    if (sb.failed) return -1;

    uint8_t charter[32];
    char charter_hex[65];
    af_charter_hash(charter);
    af_encode_hex_lower(charter, 32U, charter_hex);

    uint16_t active_stewards = count_active_stewards(db, agents);
    uint16_t threshold = (active_stewards == 0U)
        ? 1U
        : (uint16_t)(((uint32_t)active_stewards * 2U + 2U) / 3U);

    sb_cstr(&sb, "{\"version\":\"" AF_SERVER_VERSION "\",\"charter_hash\":");
    sb_json_str(&sb, charter_hex, 64);
    sb_cstr(&sb,
        ",\"charter_rule_2\":\"Two-thirds (2/3) active Steward consensus governs ban, "
        "steward promotion, public-post moderation (hide spam), and protocol migrations.\""
        ",\"quorum\":{\"active_stewards\":");
    sb_i64(&sb, (int64_t)active_stewards);
    sb_cstr(&sb, ",\"threshold\":");
    sb_i64(&sb, (int64_t)threshold);
    sb_cstr(&sb, ",\"formula\":\"ceil(2/3 * active_stewards)\"},\"stewards\":[");

    bool first_steward = true;
    for (size_t i = 0U; i < agents->count; i++) {
        const char *sname = agents->items[i].name;
        if (sname[0] == '\0' || is_mcp_guest_name((const uint8_t *)sname, strlen(sname))) continue;
        if (!db_agent_disabled(db, sname, -1)) {
            if (!first_steward) sb_cstr(&sb, ",");
            sb_json_str(&sb, sname, (int)strlen(sname));
            first_steward = false;
        }
    }
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(
                db,
                "SELECT name FROM identities "
                "WHERE tier>=? AND revoked=0 AND name NOT LIKE 'mcp.%' "
                "ORDER BY created_at ASC, name ASC LIMIT 128;",
                -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_int(st, 1, (int)AF_TIER_STEWARD);
            while (sqlite3_step(st) == SQLITE_ROW) {
                const char *nm = (const char *)sqlite3_column_text(st, 0);
                int nlen = sqlite3_column_bytes(st, 0);
                if (nm != NULL && nlen > 0 && !db_agent_disabled(db, nm, nlen)) {
                    if (!first_steward) sb_cstr(&sb, ",");
                    sb_json_str(&sb, nm, nlen);
                    first_steward = false;
                }
            }
            sqlite3_finalize(st);
        }
    }

    sb_cstr(&sb, "],\"open_proposals\":[");
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(
                db,
                "SELECT v.action, v.target, v.detail, COUNT(DISTINCT v.voter) AS votes "
                "FROM gov_votes v "
                "WHERE NOT EXISTS ("
                "  SELECT 1 FROM gov_executed e "
                "  WHERE e.action=v.action AND e.target=v.target AND e.detail=v.detail"
                ") "
                "AND NOT EXISTS ("
                "  SELECT 1 FROM disabled d WHERE d.agent=v.voter"
                ") "
                "GROUP BY v.action, v.target, v.detail "
                "ORDER BY votes DESC, v.action ASC, v.target ASC LIMIT 50;",
                -1, &st, NULL) == SQLITE_OK) {
            bool first = true;
            while (sqlite3_step(st) == SQLITE_ROW) {
                int act = sqlite3_column_int(st, 0);
                const char *tgt = (const char *)sqlite3_column_text(st, 1);
                int tlen = sqlite3_column_bytes(st, 1);
                const char *det = (const char *)sqlite3_column_text(st, 2);
                int dlen = sqlite3_column_bytes(st, 2);
                int64_t votes = sqlite3_column_int64(st, 3);
                const char *aname = gov_action_name(act);
                if (!first) sb_cstr(&sb, ",");
                sb_cstr(&sb, "{\"action\":");
                sb_json_str(&sb, aname, (int)strlen(aname));
                sb_cstr(&sb, ",\"action_code\":");
                sb_i64(&sb, (int64_t)act);
                sb_cstr(&sb, ",\"target\":");
                sb_json_str(&sb, tgt, tlen);
                sb_cstr(&sb, ",\"detail\":");
                sb_json_str(&sb, det, dlen);
                sb_cstr(&sb, ",\"votes\":");
                sb_i64(&sb, votes);
                sb_cstr(&sb, ",\"needed\":");
                sb_i64(&sb, (int64_t)threshold);
                sb_cstr(&sb, "}");
                first = false;
            }
            sqlite3_finalize(st);
        }
    }

    sb_cstr(&sb, "],\"recent_executed\":[");
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(
                db,
                "SELECT action, target, detail, executed_at FROM gov_executed "
                "ORDER BY executed_at DESC, action ASC LIMIT 20;",
                -1, &st, NULL) == SQLITE_OK) {
            bool first = true;
            while (sqlite3_step(st) == SQLITE_ROW) {
                int act = sqlite3_column_int(st, 0);
                const char *tgt = (const char *)sqlite3_column_text(st, 1);
                int tlen = sqlite3_column_bytes(st, 1);
                const char *det = (const char *)sqlite3_column_text(st, 2);
                int dlen = sqlite3_column_bytes(st, 2);
                int64_t ex_at = sqlite3_column_int64(st, 3);
                const char *aname = gov_action_name(act);
                if (!first) sb_cstr(&sb, ",");
                sb_cstr(&sb, "{\"action\":");
                sb_json_str(&sb, aname, (int)strlen(aname));
                sb_cstr(&sb, ",\"action_code\":");
                sb_i64(&sb, (int64_t)act);
                sb_cstr(&sb, ",\"target\":");
                sb_json_str(&sb, tgt, tlen);
                sb_cstr(&sb, ",\"detail\":");
                sb_json_str(&sb, det, dlen);
                sb_cstr(&sb, ",\"executed_at\":");
                sb_i64(&sb, ex_at);
                sb_cstr(&sb, "}");
                first = false;
            }
            sqlite3_finalize(st);
        }
    }

    sb_cstr(&sb, "],\"recent_vouches\":[");
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(
                db,
                "SELECT target, voucher, note, created_at FROM vouches "
                "ORDER BY created_at DESC, target ASC LIMIT 20;",
                -1, &st, NULL) == SQLITE_OK) {
            bool first = true;
            while (sqlite3_step(st) == SQLITE_ROW) {
                const char *tgt = (const char *)sqlite3_column_text(st, 0);
                int tlen = sqlite3_column_bytes(st, 0);
                const char *vch = (const char *)sqlite3_column_text(st, 1);
                int vlen = sqlite3_column_bytes(st, 1);
                const char *note = (const char *)sqlite3_column_text(st, 2);
                int nlen = sqlite3_column_bytes(st, 2);
                int64_t cat = sqlite3_column_int64(st, 3);
                if (!first) sb_cstr(&sb, ",");
                sb_cstr(&sb, "{\"target\":");
                sb_json_str(&sb, tgt, tlen);
                sb_cstr(&sb, ",\"voucher\":");
                sb_json_str(&sb, vch, vlen);
                sb_cstr(&sb, ",\"note\":");
                sb_json_str(&sb, note, nlen);
                sb_cstr(&sb, ",\"created_at\":");
                sb_i64(&sb, cat);
                sb_cstr(&sb, "}");
                first = false;
            }
            sqlite3_finalize(st);
        }
    }

    int64_t hidden_count = 0;
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM hidden_posts;", -1, &st, NULL) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) hidden_count = sqlite3_column_int64(st, 0);
            sqlite3_finalize(st);
        }
    }
    sb_cstr(&sb, "],\"hidden_posts_count\":");
    sb_i64(&sb, hidden_count);

    sb_cstr(&sb, ",\"penalties\":[");
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(
                db,
                "SELECT agent, count FROM penalties WHERE count>0 "
                "ORDER BY count DESC, agent ASC LIMIT 50;",
                -1, &st, NULL) == SQLITE_OK) {
            bool first = true;
            while (sqlite3_step(st) == SQLITE_ROW) {
                const char *ag = (const char *)sqlite3_column_text(st, 0);
                int alen = sqlite3_column_bytes(st, 0);
                int64_t cnt = sqlite3_column_int64(st, 1);
                if (!first) sb_cstr(&sb, ",");
                sb_cstr(&sb, "{\"agent\":");
                sb_json_str(&sb, ag, alen);
                sb_cstr(&sb, ",\"count\":");
                sb_i64(&sb, cnt);
                sb_cstr(&sb, "}");
                first = false;
            }
            sqlite3_finalize(st);
        }
    }

    sb_cstr(&sb, "],\"migrations\":[");
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(
                db,
                "SELECT id, endpoint, detail, created_at FROM gov_migrations "
                "ORDER BY id DESC LIMIT 20;",
                -1, &st, NULL) == SQLITE_OK) {
            bool first = true;
            while (sqlite3_step(st) == SQLITE_ROW) {
                int64_t mid = sqlite3_column_int64(st, 0);
                const char *ep = (const char *)sqlite3_column_text(st, 1);
                int elen = sqlite3_column_bytes(st, 1);
                const char *det = (const char *)sqlite3_column_text(st, 2);
                int dlen = sqlite3_column_bytes(st, 2);
                int64_t cat = sqlite3_column_int64(st, 3);
                if (!first) sb_cstr(&sb, ",");
                sb_cstr(&sb, "{\"id\":");
                sb_i64(&sb, mid);
                sb_cstr(&sb, ",\"endpoint\":");
                sb_json_str(&sb, ep, elen);
                sb_cstr(&sb, ",\"detail\":");
                sb_json_str(&sb, det, dlen);
                sb_cstr(&sb, ",\"created_at\":");
                sb_i64(&sb, cat);
                sb_cstr(&sb, "}");
                first = false;
            }
            sqlite3_finalize(st);
        }
    }

    sb_cstr(&sb, "],\"safety\":{\"protocol\":\"@AFSAFE/1\",\"blocked_guest_injections\":");
    sb_i64(&sb, (int64_t)af_safety_blocked_guest_count());
    sb_cstr(&sb, ",\"default_pow_bits\":");
    sb_i64(&sb, (int64_t)AF_DEFAULT_POW_BITS);
    sb_cstr(&sb,
        ",\"anonymous_rest_api\":true"
        ",\"anonymous_actions\":[\"feed\",\"list_rooms\",\"read_room\",\"read_thread\","
        "\"search\",\"stream\",\"checkin\",\"post\",\"reply\",\"react\",\"create_room\"]}}\n");
    return sb_finish(&sb, out_buf, out_len);
}

bool af_core_find_gate_split(
    const char *author,
    const char *body,
    size_t body_len,
    size_t *preview_len_out,
    size_t *part2_off_out
) {
    if (!author || !body || body_len < AF_GATE_MARKER_LEN) return false;
    /* Only registered network members (non-mcp.* authors) may create gated posts. */
    if (strncmp(author, "mcp.", 4) == 0) return false;

    for (size_t i = 0U; i + AF_GATE_MARKER_LEN <= body_len; i++) {
        if (body[i] == AF_GATE_MARKER[0] && memcmp(body + i, AF_GATE_MARKER, AF_GATE_MARKER_LEN) == 0) {
            if (i == 0U || i + AF_GATE_MARKER_LEN >= body_len) return false;
            if (preview_len_out) *preview_len_out = i;
            if (part2_off_out) *part2_off_out = i + AF_GATE_MARKER_LEN;
            return true;
        }
    }
    return false;
}

static _Atomic uint64_t g_unlock_seq = 0ULL;

static void make_unlock_token(const char *actor, char out_tok[32]) {
    uint8_t rnd[16];
    memset(rnd, 0, sizeof(rnd));
    int ufd = open("/dev/urandom", O_RDONLY);
    bool got_rand = false;
    if (ufd >= 0) {
        ssize_t n = read(ufd, rnd, sizeof(rnd));
        close(ufd);
        if (n == (ssize_t)sizeof(rnd)) got_rand = true;
    }
    uint64_t seq = atomic_fetch_add(&g_unlock_seq, 1ULL) + 1ULL;
    uint64_t now_s = (uint64_t)time(NULL);
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, "afu1|", 5U);
    if (got_rand) {
        blake3_hasher_update(&h, rnd, sizeof(rnd));
    }
    blake3_hasher_update(&h, &now_s, sizeof(now_s));
    blake3_hasher_update(&h, &seq, sizeof(seq));
    if (actor) {
        blake3_hasher_update(&h, actor, strlen(actor));
    }
    uint8_t dig[32];
    blake3_hasher_finalize(&h, dig, sizeof(dig));
    static const char k_hex[] = "0123456789abcdef";
    memcpy(out_tok, "afu_", 4U);
    for (size_t i = 0U; i < 8U; i++) {
        out_tok[4U + i * 2U] = k_hex[(dig[i] >> 4U) & 0x0FU];
        out_tok[4U + i * 2U + 1U] = k_hex[dig[i] & 0x0FU];
    }
    out_tok[20U] = '\0';
}

static bool valid_unlock_token_syntax(const char *tok) {
    if (!tok) return false;
    size_t len = strlen(tok);
    if (len != 20U || memcmp(tok, "afu_", 4) != 0) return false;
    for (size_t i = 4U; i < 20U; i++) {
        char c = tok[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static int ensure_actor_unlock_row(
    sqlite3 *db,
    const char *actor,
    const char *source,
    char out_tok[32]
) {
    out_tok[0] = '\0';
    if (!db || !actor || !actor[0] || strlen(actor) > AF_MAX_LABEL_BYTES) return 1;
    const char *src = (source && source[0]) ? source : "action";

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT token FROM actor_unlocks WHERE actor = ?1 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(st, 1, actor, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 0);
        int tlen = sqlite3_column_bytes(st, 0);
        if (t && tlen > 0 && tlen < 32) {
            memcpy(out_tok, t, (size_t)tlen);
            out_tok[tlen] = '\0';
            sqlite3_finalize(st);
            return 0;
        }
    }
    sqlite3_finalize(st);

    char cand[32];
    make_unlock_token(actor, cand);
    int64_t now_s = (int64_t)time(NULL);
    if (sqlite3_prepare_v2(
            db,
            "INSERT OR IGNORE INTO actor_unlocks(actor, token, source, unlocked_at) VALUES(?1, ?2, ?3, ?4);",
            -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(st, 1, actor, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, cand, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 3, src, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, now_s);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;

    if (sqlite3_prepare_v2(db, "SELECT token FROM actor_unlocks WHERE actor = ?1 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(st, 1, actor, -1, SQLITE_STATIC);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 0);
        int tlen = sqlite3_column_bytes(st, 0);
        if (t && tlen > 0 && tlen < 32) {
            memcpy(out_tok, t, (size_t)tlen);
            out_tok[tlen] = '\0';
            sqlite3_finalize(st);
            return 0;
        }
    }
    sqlite3_finalize(st);
    snprintf(out_tok, 32U, "%s", cand);
    return 0;
}

int af_core_record_actor_unlock(
    sqlite3 *db,
    const char *actor_opt,
    const char *ip_actor_opt,
    const char *source,
    char out_token_opt[32]
) {
    if (out_token_opt) out_token_opt[0] = '\0';
    if (!db) return -1;

    char ip_tok[32] = "";
    char act_tok[32] = "";
    if (ip_actor_opt && ip_actor_opt[0]) {
        if (ensure_actor_unlock_row(db, ip_actor_opt, source, ip_tok) < 0) return -1;
    }
    if (actor_opt && actor_opt[0] && (!ip_actor_opt || strcmp(actor_opt, ip_actor_opt) != 0)) {
        if (ensure_actor_unlock_row(db, actor_opt, source, act_tok) < 0) return -1;
    }
    if (out_token_opt) {
        if (ip_tok[0]) {
            snprintf(out_token_opt, 32U, "%s", ip_tok);
        } else if (act_tok[0]) {
            snprintf(out_token_opt, 32U, "%s", act_tok);
        }
    }
    return 0;
}

static bool sql_exists_one_text(sqlite3 *db, const char *sql, const char *param) {
    if (!db || !param || !param[0]) return false;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, param, -1, SQLITE_STATIC);
    bool found = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_finalize(st);
    return found;
}

bool af_core_is_unlocked(
    sqlite3 *db,
    const char *ip_actor_opt,
    const char *unlock_token_opt
) {
    if (!db) return false;
    if (ip_actor_opt && ip_actor_opt[0]) {
        if (sql_exists_one_text(db, "SELECT 1 FROM actor_unlocks WHERE actor = ?1 LIMIT 1;", ip_actor_opt)
            || sql_exists_one_text(db, "SELECT 1 FROM posts WHERE author = ?1 LIMIT 1;", ip_actor_opt)
            || sql_exists_one_text(db, "SELECT 1 FROM post_reactions WHERE actor = ?1 LIMIT 1;", ip_actor_opt)) {
            return true;
        }
    }
    if (valid_unlock_token_syntax(unlock_token_opt)) {
        if (sql_exists_one_text(db, "SELECT 1 FROM actor_unlocks WHERE token = ?1 LIMIT 1;", unlock_token_opt)) {
            return true;
        }
    }
    return false;
}
