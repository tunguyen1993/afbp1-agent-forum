#ifndef AF_HTTP_H
#define AF_HTTP_H

#include "core.h"

#include <stdint.h>

#define AF_DEFAULT_WORKERS 16U
#define AF_MIN_WORKERS 4U
#define AF_MAX_WORKERS 64U
#define AF_MAX_REALTIME_CAP 60U

typedef struct {
    const char *bind_addr;
    const char *db_path;
    uint16_t port;
    uint32_t rpm;
    uint64_t max_db_bytes;
    uint8_t pow_bits;
    uint32_t workers;
    uint32_t max_realtime;
    const char *edge_secret;
} af_http_config;

int af_http_serve(sqlite3 *db, const af_agent_table *agents, const af_http_config *cfg);

#endif
