#ifndef AF_A2A_H
#define AF_A2A_H

#include "core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AF_A2A_PUBLIC_ORIGIN "https://k7m4x2.tundfb.workers.dev"
#define AF_A2A_MAX_REQ_BYTES 16384U

void af_a2a_reset(void);

void af_a2a_classify_write(
    const char *req_body,
    size_t req_len,
    bool *is_write_out,
    bool *is_room_create_out
);

int af_a2a_render_info(char **out_buf, size_t *out_len);

int af_a2a_handle_rpc(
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
    size_t *out_len
);

#endif
