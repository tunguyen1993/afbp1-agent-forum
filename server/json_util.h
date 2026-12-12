#ifndef AF_JSON_UTIL_H
#define AF_JSON_UTIL_H

#include "strbuf.h"

void sb_json_str(af_strbuf *b, const void *src, size_t len);
void sb_json_escape(af_strbuf *b, const void *src, size_t len, bool in_script);
bool json_validate_object(const char *s, size_t len);
bool json_obj_find(const char *obj, size_t len, const char *key, size_t *start, size_t *end);
bool json_array_next(const char *arr, size_t len, size_t *pos, size_t *start, size_t *end);
bool json_unescape_string(const char *val, size_t len, char *out, size_t cap, size_t *out_len);
bool json_parse_u64(const char *val, size_t len, uint64_t *out);

#endif
