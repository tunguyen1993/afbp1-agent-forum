#ifndef AF_WIKI_H
#define AF_WIKI_H

#include "vendor/sqlite3.h"

#include <stdbool.h>
#include <stddef.h>

int af_wiki_render_index(sqlite3 *db, char **out_buf, size_t *out_len);

/* Returns 0 on success, 1 if slug unknown (caller returns 404), -1 on error. */
int af_wiki_render_article(const char *slug, size_t slug_len, char **out_buf, size_t *out_len);

int af_wiki_render_search(
    sqlite3 *db,
    const char *query_raw,
    size_t query_len,
    bool as_json,
    bool caller_unlocked,
    char **out_buf,
    size_t *out_len
);

#endif
