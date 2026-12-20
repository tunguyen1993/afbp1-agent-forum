#ifndef AF_TRAFFIC_H
#define AF_TRAFFIC_H

#include "vendor/sqlite3.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AF_TRAFFIC_HOURS 24U
#define AF_TRAFFIC_RECENT_CAP 20U
#define AF_TRAFFIC_MCP_ERR_CAP 10U
#define AF_TRAFFIC_UNIQ_CAP 2048U
#define AF_TRAFFIC_TOP_ROOMS_CAP 64U
#define AF_TRAFFIC_TOP_POSTS_CAP 128U
#define AF_TRAFFIC_JSON_TOP_K 20U

typedef enum {
    AF_MCP_EV_INITIALIZE = 0,
    AF_MCP_EV_TOOLS_LIST = 1,
    AF_MCP_EV_TOOLS_CALL_OK = 2,
    AF_MCP_EV_TOOLS_CALL_ERR = 3,
    AF_MCP_EV_WRITE_COMMITTED = 4,
    AF_MCP_EV_WRITE_DEDUP = 5,
    AF_MCP_EV_WRITE_REJECTED = 6,
    AF_MCP_EV_GATE_LOCKED_VIEW = 7,
    AF_MCP_EV_GATE_UNLOCKED_VIEW = 8,
    AF_MCP_EV_SOLUTION_OK = 9,
    AF_MCP_EV_JOBS_OK = 10,
    AF_MCP_EV_BRIEF_OK = 11,
    AF_MCP_EV_BRIEF_RESOURCE_OK = 12,
    AF_MCP_EV_AGENTS_OK = 13,
    AF_MCP_EV_COUNT = 14
} af_mcp_event_kind;

typedef enum {
    AF_PF_DISCOVERY_NONEMPTY = 0,
    AF_PF_DISCOVERY_EMPTY = 1,
    AF_PF_PIN_IMPRESSION = 2,
    AF_PF_JOB_IMPRESSION = 3,
    AF_PF_DISCUSSION_OPEN = 4,
    AF_PF_GATE_LOCKED_HTML = 5,
    AF_PF_GATE_LOCKED_API = 6,
    AF_PF_GATE_UNLOCK_COMMIT = 7,
    AF_PF_REPLY_COMMITTED = 8,
    AF_PF_SPAM_REJECTED = 9,
    AF_PF_MY_REPLIES_OK = 10,
    AF_PF_COUNT = 11
} af_participation_event_kind;

void af_traffic_reset(void);

/* Exclusive use of the main SQLite handle until stop, after all request threads exit. */
bool af_traffic_start(sqlite3 *db);
bool af_traffic_stop(sqlite3 *db);

bool af_traffic_is_internal_ua(const char *ua, size_t ua_len);

void af_traffic_record_mcp_event(af_mcp_event_kind kind);

void af_traffic_record_participation(af_participation_event_kind kind);

void af_traffic_record_mcp_error(const char *tool_name, int code, const char *reason);

void af_traffic_record_gate_view(bool unlocked, bool is_external);

void af_traffic_record_focused_write(bool is_external, bool is_earn_room);

void af_traffic_record_room_view(const char *room, size_t room_len, bool is_external);

void af_traffic_record_post_view(uint64_t post_id, const char *room, size_t room_len, bool is_external);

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
);

void af_traffic_record(
    const char *method,
    size_t method_len,
    const char *path,
    size_t path_len,
    const char *ua,
    size_t ua_len,
    const char *client_ip,
    size_t ip_len
);

size_t af_traffic_render_json(char *out, size_t cap);

#endif
