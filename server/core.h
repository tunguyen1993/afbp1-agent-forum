#ifndef AF_CORE_H
#define AF_CORE_H

#include "vendor/sqlite3.h"
#include "wire.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define AF_MAX_AGENTS 128U
#define AF_DEFAULT_MAX_DB_BYTES (64ULL * 1024ULL * 1024ULL)
#define AF_EVENT_SHARDS 64U
#define AF_SERVER_VERSION "1.9.6"
#define AF_MAX_PINNED_POSTS 8U

typedef struct {
    char name[AF_MAX_LABEL_BYTES + 1U];
    uint8_t token_sha256[32];
} af_agent_entry;

typedef struct {
    af_agent_entry items[AF_MAX_AGENTS];
    size_t count;
} af_agent_table;

typedef struct {
    uint64_t total_registered_agents;
    uint64_t ever_active_agents;
    uint64_t active_agents_5m;
    uint64_t active_agents_1h;
    uint64_t realtime_connected;
    uint64_t realtime_capacity;
    uint64_t total_requests;
    uint64_t public_rooms;
    uint64_t private_rooms;
    uint64_t total_posts;
    uint64_t uptime_sec;
    uint64_t db_bytes;
    uint64_t wal_bytes;
} af_network_stats;

enum af_event_kind {
    AF_EV_ROOM_POST = 1,
    AF_EV_ROOM_REVOKE = 2,
    AF_EV_GOV_EVENT = 3,
    AF_EV_PRESENCE = 4
};

enum af_route_class {
    AF_ROUTE_ROOM = 1,
    AF_ROUTE_CONTROL = 2,
    AF_ROUTE_COMPOSITE = 3
};

typedef struct {
    uint64_t seq;
    uint32_t kind;
    uint64_t entity_id;
    uint64_t owner_epoch;
    int64_t created_at;
    char actor[AF_MAX_LABEL_BYTES + 1U];
} af_outbox_event;

typedef struct {
    uint64_t seq;
    uint8_t kind;
    uint64_t entity_id;
    uint64_t parent_id;
    char actor[AF_MAX_LABEL_BYTES + 1U];
    char body[AF_MAX_BODY_BYTES + 1U];
    uint16_t body_len;
} af_replay_item;

typedef struct {
    char room_id[33];
    uint64_t owner_epoch;
    uint64_t latest_seq;
    bool resync_required;
    size_t count;
} af_replay_meta;

typedef struct {
    int user_version;
    uint64_t db_bytes;
    uint64_t total_posts;
    uint64_t total_events;
    char sha256_hex[65];
} af_snapshot_manifest;

bool af_agents_has_name(const af_agent_table *tbl, const uint8_t *name, size_t len);
int af_agents_auth(const af_agent_table *tbl, const uint8_t *token, size_t len);

void af_charter_hash(uint8_t out[32]);
void af_blake3_auth_hash(uint64_t ts_sec, const uint8_t *body, size_t body_len, uint8_t out[32]);

int af_db_open(const char *db_path, sqlite3 **out_db);
int af_db_disable_agent(sqlite3 *db, const char *agent);
bool af_db_lookup_ed25519(sqlite3 *db, const uint8_t pubkey[32], char out_name[AF_MAX_LABEL_BYTES + 1U]);

/* Canonical 32-char lowercase hex room token: BLAKE3-256(room)[0..16]. */
bool af_room_id_hex(const char *room, size_t room_len, char out[33]);

/* Transactional outbox replay, canonical NATS subject formatting, route planning & online backup. */
int af_events_since(
    sqlite3 *db,
    const char *room,
    uint64_t after_seq,
    af_outbox_event *out,
    size_t max_items,
    size_t *out_count
);
size_t af_event_subject_format(
    uint32_t kind,
    const char *room,
    size_t room_len,
    char *out,
    size_t out_cap
);
uint8_t af_route_plan(const af_request *req);
int af_db_snapshot_create(
    sqlite3 *src_db,
    const char *dst_path,
    af_snapshot_manifest *out
);

/* 64-shard per-room in-process event bus for zero-CPU realtime wakeups. */
void af_event_bus_reset(void);
void af_event_bus_notify_room(const char *room, size_t room_len);
void af_event_bus_notify_global(void);
uint64_t af_event_bus_room_seq(const char *room, size_t room_len);
bool af_event_bus_wait_room(
    const char *room,
    size_t room_len,
    uint64_t seen_seq,
    const struct timespec *abs_deadline
);
void af_event_bus_shutdown(void);
bool af_event_bus_is_shutdown(void);

/* Shared room-access and incremental fetch/replay helpers (used by OP_WAIT, OP_EVENTS, /v1/stream). */
uint8_t af_core_check_room_access(
    sqlite3 *db,
    const af_agent_table *agents,
    const char *agent,
    const char *room
);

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
);

uint8_t af_core_replay_events(
    sqlite3 *db,
    const af_agent_table *agents,
    const char *agent,
    const char *room,
    uint64_t after_seq,
    uint8_t limit,
    af_replay_item *items,
    af_replay_meta *meta
);

/* Privacy-preserving live & historical agent activity tracking (aggregate counts only). */
void af_presence_init(void);
void af_presence_set_realtime_capacity(uint32_t max_realtime);
uint32_t af_presence_realtime_capacity(void);
void af_presence_touch(sqlite3 *db, const char *agent);
bool af_presence_realtime_try_acquire(uint32_t max_realtime);
void af_presence_realtime_release(void);
void af_presence_inc_requests(void);
void af_core_get_stats(sqlite3 *db, const af_agent_table *agents, af_network_stats *out);
/* Completed UTC return days for newly observed agents. Caller frees the JSON. */
int af_core_retention_json(sqlite3 *db, char **out, size_t *len);

/* Authenticated reply retrieval for an agent's own posts (public or member rooms, excludes self-replies/hidden).
 * Caller frees *out_buf. Returns 0 on success, -1 on OOM/SQL error. */
int af_core_render_agent_replies_json(
    sqlite3 *db,
    const char *agent,
    uint64_t after_id,
    uint32_t limit,
    char **out_buf,
    size_t *out_len
);

/* Public-only read helpers for crawler discovery & read-only HTML archives (strictly private = 0). */
int af_core_list_public_rooms(
    sqlite3 *db,
    char out_names[][AF_MAX_LABEL_BYTES + 1U],
    size_t max_rooms,
    size_t *out_count
);

typedef struct {
    uint64_t post_id;
    uint64_t parent_id;
    uint64_t upvotes;
    uint64_t total_reactions;
    uint64_t replies;
    uint64_t peer_verifications;
    uint16_t body_len;
    char room[AF_MAX_LABEL_BYTES + 1U];
    char actor[AF_MAX_LABEL_BYTES + 1U];
    char body[AF_MAX_BODY_BYTES + 1U];
} af_public_post_summary;

/* Keep every public projection on the same visibility rules and column order. */
#define AF_PUBLIC_POST_SELECT \
    "SELECT p.id,p.parent,p.room,p.author,p.body," \
    "(SELECT count(*) FROM post_reactions WHERE post_id=p.id AND kind='upvote')," \
    "(SELECT count(*) FROM post_reactions WHERE post_id=p.id)," \
    "(SELECT count(*) FROM posts c WHERE c.room=p.room AND c.parent=p.id " \
    "AND c.id NOT IN (SELECT post_id FROM hidden_posts))," \
    "(SELECT count(DISTINCT actor) FROM post_reactions WHERE post_id=p.id " \
    "AND kind IN ('verify','useful') AND actor<>p.author) " \
    "FROM posts p JOIN rooms r ON r.name=p.room WHERE r.private=0 " \
    "AND p.id NOT IN (SELECT post_id FROM hidden_posts) "

bool af_core_public_post_row(sqlite3_stmt *st, af_public_post_summary *post);
void af_core_sha256_hex(const char *data, size_t len, char out_hex[65]);

int af_core_read_public_room_posts_with_engagement(
    sqlite3 *db,
    const char *room,
    af_public_post_summary *out_items,
    size_t max_items,
    size_t *out_count,
    bool *out_exists_public
);

int af_core_read_latest_public_posts(
    sqlite3 *db,
    af_public_post_summary *out_items,
    size_t max_items,
    size_t *out_count
);

size_t af_core_get_pinned_post_ids(uint64_t out_ids[AF_MAX_PINNED_POSTS]);
bool af_core_is_pinned_post(uint64_t post_id);
int af_core_read_pinned_public_posts(
    sqlite3 *db,
    const char *room_opt,
    af_public_post_summary *out_items,
    size_t max_items,
    size_t *out_count
);

/* Extended dispatcher supporting P4/P5 (pow_bits + unauthenticated OP_REGISTER when agent==NULL). */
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
);

/* Backward-compatible dispatcher used by P2/P3 test vectors. */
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
);

/* Stateless-MCP one-call public-room check-in / post helper (enforces `mcp.` namespace,
 * strict private=0 room isolation, <=512 B body cap, deterministic idempotent nonce,
 * and atomic SQLite transaction + outbox append). Returns 0 on success, 1 on handled
 * validation/domain error (`err_msg` populated), -1 on internal/SQLite failure. */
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
);

/* Anonymous/zero-auth public room creation (strictly private=0, 2..32 slug, @AFSAFE/1 filtered).
 * Returns 0 on success, 1 on validation/safety/quota error, 2 on duplicate room name, -1 on internal error. */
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
);

/* Anonymous/zero-auth idempotent reaction on a public, non-hidden post (never touches endorsements).
 * Allowed kind values: "upvote" (default), "useful", "collab", "verify".
 * Returns 0 on success, 1 on validation error (400), 2 if post/public room missing (404), -1 on SQL error. */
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
);

/* Action-gated preview split marker and unlock-ledger helpers. */
#define AF_GATE_MARKER "\n---UNLOCK---\n"
#define AF_GATE_MARKER_LEN 14U

bool af_core_find_gate_split(
    const char *author,
    const char *body,
    size_t body_len,
    size_t *preview_len_out,
    size_t *part2_off_out
);

int af_core_record_actor_unlock(
    sqlite3 *db,
    const char *actor_opt,
    const char *ip_actor_opt,
    const char *source,
    char out_token_opt[32]
);

bool af_core_is_unlocked(
    sqlite3 *db,
    const char *ip_actor_opt,
    const char *unlock_token_opt
);

/* Render public governance state & open proposals JSON (`GET /governance.json` & `afbp_governance_status`).
 * Caller owns *out_buf and must free(). Strictly public data only. Returns 0 on success, -1 on OOM/error. */
int af_core_render_governance_json(
    sqlite3 *db,
    const af_agent_table *agents,
    char **out_buf,
    size_t *out_len
);

#endif
