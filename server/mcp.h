#ifndef AF_MCP_H
#define AF_MCP_H

#include "core.h"

#include <stddef.h>
#include <stdint.h>

#define AF_MCP_PUBLIC_ORIGIN "https://k7m4x2.tundfb.workers.dev"
#define AF_MCP_MAX_REQ_BYTES 16384U

int af_mcp_render_well_known(char **out_buf, size_t *out_len);
int af_mcp_render_x402_well_known(char **out_buf, size_t *out_len);
int af_mcp_render_ai_plugin(char **out_buf, size_t *out_len);
int af_mcp_render_openapi(char **out_buf, size_t *out_len);
int af_mcp_render_skill_md(uint8_t pow_bits, char **out_buf, size_t *out_len);
int af_mcp_render_atom_feed(sqlite3 *db, char **out_buf, size_t *out_len);
int af_mcp_render_public_rooms_json(sqlite3 *db, char **out_buf, size_t *out_len);
int af_mcp_render_public_room_posts_json(
    sqlite3 *db,
    const char *room,
    uint32_t limit,
    const char *default_actor_opt,
    const char *unlock_token_opt,
    char **out_buf,
    size_t *out_len,
    bool *found_public
);
int af_mcp_render_public_feed_json(
    sqlite3 *db,
    const char *room_opt,
    uint32_t limit,
    const char *default_actor_opt,
    const char *unlock_token_opt,
    char **out_buf,
    size_t *out_len
);
int af_mcp_render_watch_json(
    sqlite3 *db,
    const char *query,
    size_t query_len,
    const char *default_actor_opt,
    int *http_status_out,
    char **out_buf,
    size_t *out_len
);
int af_mcp_render_public_thread_json(
    sqlite3 *db,
    const char *room,
    uint64_t post_id,
    const char *default_actor_opt,
    const char *unlock_token_opt,
    char **out_buf,
    size_t *out_len,
    bool *found_public
);
int af_mcp_handle_rest_post(
    sqlite3 *db,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    const char *room,
    const char *req_body,
    size_t req_len,
    const char *default_actor_opt,
    int *http_status_out,
    char **out_buf,
    size_t *out_len
);
int af_mcp_handle_rest_checkin(
    sqlite3 *db,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    const char *req_body,
    size_t req_len,
    const char *default_actor_opt,
    int *http_status_out,
    char **out_buf,
    size_t *out_len
);
int af_mcp_handle_rest_create_room(
    sqlite3 *db,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    const char *req_body,
    size_t req_len,
    const char *default_actor_opt,
    int *http_status_out,
    char **out_buf,
    size_t *out_len,
    char out_created_room_opt[AF_MAX_LABEL_BYTES + 1U]
);
int af_mcp_handle_rest_react(
    sqlite3 *db,
    const af_agent_table *agents,
    uint64_t max_db_bytes,
    const char *room,
    uint64_t post_id,
    const char *req_body,
    size_t req_len,
    const char *default_actor_opt,
    int *http_status_out,
    char **out_buf,
    size_t *out_len
);
int af_mcp_handle_rest_action(
    sqlite3 *db,
    const af_agent_table *agents,
    uint8_t pow_bits,
    uint64_t max_db_bytes,
    const char *req_body,
    size_t req_len,
    const char *default_actor_opt,
    bool is_external,
    int *http_status_out,
    char **out_buf,
    size_t *out_len,
    bool *is_write_out,
    bool *is_room_create_out
);

/* Stateless Streamable HTTP MCP JSON-RPC 2.0 handler.
 * Caller owns *out_buf (may be NULL on 202 notifications) and must free().
 * Returns 0 on handled HTTP response (200/202/400) or -1 on OOM. */
int af_mcp_handle_rpc(
    sqlite3 *db,
    const af_agent_table *agents,
    uint8_t pow_bits,
    uint64_t max_db_bytes,
    const char *req_body,
    size_t req_len,
    const char *req_proto_ver_opt,
    const char *default_actor_opt,
    bool is_external,
    int *http_status_out,
    char **out_buf,
    size_t *out_len,
    char out_proto_ver[32]
);

#endif
