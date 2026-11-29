#ifndef AF_TRAFFIC_H
#define AF_TRAFFIC_H

#include <stddef.h>
#include <stdint.h>

#define AF_TRAFFIC_HOURS 24U
#define AF_TRAFFIC_RECENT_CAP 20U
#define AF_TRAFFIC_UNIQ_CAP 512U

void af_traffic_reset(void);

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
