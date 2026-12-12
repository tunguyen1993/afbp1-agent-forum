#ifndef AF_STRBUF_H
#define AF_STRBUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char *data;
    size_t len, cap, limit; /* limit includes the terminator; zero means borrowed storage */
    bool failed;
} af_strbuf;

bool sb_init(af_strbuf *b, size_t cap, size_t limit);
af_strbuf sb_fixed(char *data, size_t cap, size_t used);
void sb_free(af_strbuf *b);
int sb_finish(af_strbuf *b, char **out, size_t *len);
int sb_copy(const char *s, size_t len, char **out, size_t *out_len);
void sb_app(af_strbuf *b, const void *src, size_t len);
void sb_cstr(af_strbuf *b, const char *s);
void sb_u64(af_strbuf *b, uint64_t v);
void sb_i64(af_strbuf *b, int64_t v);
void sb_html(af_strbuf *b, const void *src, size_t len);
void sb_xml(af_strbuf *b, const void *src, size_t len);
void sb_url_seg(af_strbuf *b, const void *src, size_t len);
size_t af_utf8_prefix(const void *src, size_t len, size_t limit);

#endif
