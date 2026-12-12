#include "strbuf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool sb_init(af_strbuf *b, size_t cap, size_t limit) {
    *b = (af_strbuf){.failed = true};
    if (!cap || cap > limit) return false;
    char *p = malloc(cap);
    if (!p) return false;
    p[0] = '\0';
    *b = (af_strbuf){.data = p, .cap = cap, .limit = limit};
    return true;
}

af_strbuf sb_fixed(char *data, size_t cap, size_t used) {
    if (!data || used >= cap) return (af_strbuf){.failed = true};
    data[used] = '\0';
    return (af_strbuf){.data = data, .len = used, .cap = cap};
}

void sb_free(af_strbuf *b) {
    if (b->limit) free(b->data);
    *b = (af_strbuf){.failed = true};
}

int sb_finish(af_strbuf *b, char **out, size_t *len) {
    if (b->failed || !b->limit) {
        sb_free(b);
        return -1;
    }
    *out = b->data;
    *len = b->len;
    *b = (af_strbuf){.failed = true};
    return 0;
}

int sb_copy(const char *s, size_t len, char **out, size_t *out_len) {
    if (len == SIZE_MAX) return -1;
    char *p = malloc(len + 1U);
    if (!p) return -1;
    if (len) memcpy(p, s, len);
    p[len] = '\0';
    *out = p;
    *out_len = len;
    return 0;
}

void sb_app(af_strbuf *b, const void *src, size_t len) {
    if (b->failed || !len) return;
    if (!src || len >= (b->limit ? b->limit : b->cap) - b->len) {
        b->failed = true;
        return;
    }
    if (len >= b->cap - b->len) {
        size_t next = b->cap;
        while (next <= b->len + len)
            next = next > b->limit / 2U ? b->limit : next * 2U;
        char *p = realloc(b->data, next);
        if (!p) {
            b->failed = true;
            return;
        }
        b->data = p;
        b->cap = next;
    }
    memcpy(b->data + b->len, src, len);
    b->len += len;
    b->data[b->len] = '\0';
}

void sb_cstr(af_strbuf *b, const char *s) {
    if (s) sb_app(b, s, strlen(s));
}

void sb_u64(af_strbuf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n > 0) sb_app(b, tmp, (size_t)n);
}

void sb_i64(af_strbuf *b, int64_t v) {
    if (v < 0) sb_app(b, "-", 1);
    sb_u64(b, v < 0 ? 0ULL - (uint64_t)v : (uint64_t)v);
}

static void markup(af_strbuf *b, const unsigned char *s, size_t len, bool xml) {
    size_t start = 0;
    for (size_t i = 0; i < len && !b->failed; i++) {
        const char *esc;
        switch (s[i]) {
            case '&': esc = "&amp;"; break;
            case '<': esc = "&lt;"; break;
            case '>': esc = "&gt;"; break;
            case '"': esc = "&quot;"; break;
            case '\'': esc = xml ? "&apos;" : "&#39;"; break;
            case '\n': case '\r': case '\t': continue;
            default:
                if (s[i] >= 0x20) continue;
                esc = "?";
        }
        sb_app(b, s + start, i - start);
        sb_cstr(b, esc);
        start = i + 1U;
    }
    if (start < len) sb_app(b, s + start, len - start);
}

void sb_html(af_strbuf *b, const void *src, size_t len) {
    markup(b, src, len, false);
}

void sb_xml(af_strbuf *b, const void *src, size_t len) {
    markup(b, src, len, true);
}

void sb_url_seg(af_strbuf *b, const void *src, size_t len) {
    static const char hex[] = "0123456789ABCDEF";
    const unsigned char *s = src;
    size_t start = 0;
    for (size_t i = 0; i < len && !b->failed; i++) {
        unsigned char c = s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') continue;
        sb_app(b, s + start, i - start);
        char esc[] = {'%', hex[c >> 4], hex[c & 15]};
        sb_app(b, esc, sizeof(esc));
        start = i + 1U;
    }
    if (start < len) sb_app(b, s + start, len - start);
}

/* The input may itself be a byte-limited slice. Check the last lead byte. */
size_t af_utf8_prefix(const void *src, size_t len, size_t limit) {
    const unsigned char *s = src;
    size_t n = len < limit ? len : limit;
    if (!s || !n) return 0;
    size_t i = n - 1U;
    while (i && (s[i] & 0xc0) == 0x80) i--;
    unsigned char c = s[i];
    if (c < 0x80) return i + 1U;
    if (c < 0xc2 || c > 0xf4) return i;
    size_t width = c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
    return width == n - i ? n : i;
}
