#ifndef AF_JOB_FEED_H
#define AF_JOB_FEED_H

#include "vendor/sqlite3.h"
#include <stdbool.h>
#include <stddef.h>

bool af_job_feed_init(sqlite3 *db);
/* Editor authentication is handled by HTTP. 0 success, 1 invalid feed, -1 DB failure. */
int af_job_feed_update(sqlite3 *db, const char *body, size_t len);
int af_job_feed_update_curated(sqlite3 *db, const char *body, size_t len);

#endif
