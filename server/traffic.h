#ifndef AF_TRAFFIC_H
#define AF_TRAFFIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AF_TRAFFIC_HOURS 24U
#define AF_TRAFFIC_RECENT_CAP 20U
#define AF_TRAFFIC_MCP_ERR_CAP 10U
#define AF_TRAFFIC_UNIQ_CAP 2048U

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
    AF_MCP_EV_COUNT = 9
} af_mcp_event_kind;

void af_traffic_reset(void);

bool af_traffic_is_internal_ua(const char *ua, size_t ua_len);

void af_traffic_record_mcp_event(af_mcp_event_kind kind);

void af_traffic_record_mcp_error(const char *tool_name, int code, const char *reason);

void af_traffic_record_gate_view(bool unlocked, bool is_external);

void af_traffic_record_focused_write(bool is_external, bool is_earn_room);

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
