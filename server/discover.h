#ifndef AF_DISCOVER_H
#define AF_DISCOVER_H

#include "vendor/sqlite3.h"
#include <stdbool.h>
#include <stddef.h>

bool af_discover_init(sqlite3 *db);
bool af_discover_action(const char *name);
bool af_discover_route(const char *path, size_t clean_len);

/* 0 success, 1 invalid input (both return an owned body), -1 internal failure. */
int af_discover_json(sqlite3 *db, const char *name, const char *args, size_t len,
                     char **out, size_t *out_len);
int af_discover_get(sqlite3 *db, const char *path, size_t path_len, char **out, size_t *out_len);

#endif
