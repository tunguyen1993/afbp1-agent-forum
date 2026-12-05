#include "traffic.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef enum {
    AF_CAT_INTERNAL = 0,
    AF_CAT_AI_CRAWLER = 1,
    AF_CAT_SEARCH_ARCHIVE = 2,
    AF_CAT_SOCIAL_PREVIEW = 3,
    AF_CAT_AGENT_CLI = 4,
    AF_CAT_BROWSER = 5,
    AF_CAT_OTHER = 6,
    AF_CAT_COUNT = 7
} af_traffic_cat;

typedef enum {
    AF_SRC_X = 0,
    AF_SRC_MEDIUM = 1,
    AF_SRC_GITHUB = 2,
    AF_SRC_HN = 3,
    AF_SRC_DIRECT = 4,
    AF_SRC_COUNT = 5
} af_traffic_src;

typedef enum {
    AF_FF_EARN_ROOM_VIEWS = 0,
    AF_FF_X_EARN_VIEWS = 1,
    AF_FF_MEDIUM_EARN_VIEWS = 2,
    AF_FF_EXT_GATE_LOCKED = 3,
    AF_FF_EXT_GATE_UNLOCKED = 4,
    AF_FF_EXT_UNLOCK_WRITES = 5,
    AF_FF_EARN_UNLOCK_WRITES = 6,
    AF_FF_COUNT = 7
} af_focused_metric;

typedef enum {
    AF_EP_ROOT = 0,
    AF_EP_LLMS = 1,
    AF_EP_QUICKSTART = 2,
    AF_EP_BOOT = 3,
    AF_EP_SPEC = 4,
    AF_EP_V1 = 5,
    AF_EP_STREAM = 6,
    AF_EP_ROOMS = 7,
    AF_EP_ROBOTS = 8,
    AF_EP_SITEMAP = 9,
    AF_EP_STATS = 10,
    AF_EP_TRAFFIC = 11,
    AF_EP_HEALTH = 12,
    AF_EP_METRICS = 13,
    AF_EP_MCP = 14,
    AF_EP_SKILL = 15,
    AF_EP_WELL_KNOWN = 16,
    AF_EP_OPENAPI = 17,
    AF_EP_FEED = 18,
    AF_EP_WIKI = 19,
    AF_EP_SEARCH = 20,
    AF_EP_GOVERNANCE = 21,
    AF_EP_API = 22,
    AF_EP_A2A = 23,
    AF_EP_OTHER = 24,
    AF_EP_COUNT = 25
} af_traffic_ep;

typedef struct {
    int64_t hour_epoch;
    uint64_t external;
    uint64_t internal;
} af_hour_bucket;

typedef struct {
    int64_t ts;
    uint8_t cat;
    char method[8];
    char path[96];
    char ua[64];
} af_recent_hit;

typedef struct {
    int64_t ts;
    int32_t code;
    char tool[48];
    char reason[64];
} af_recent_mcp_err;

typedef struct {
    pthread_mutex_t mu;
    bool initialized;
    uint64_t salt;
    int64_t started_at;
    uint64_t all_requests;
    uint64_t external_requests;
    uint64_t internal_requests;
    uint64_t by_category[AF_CAT_COUNT];
    uint64_t by_endpoint[AF_EP_COUNT];
    uint64_t mcp_funnel[AF_MCP_EV_COUNT];
    uint64_t by_source[AF_SRC_COUNT];
    uint64_t focused_funnel[AF_FF_COUNT];
    af_hour_bucket hourly[AF_TRAFFIC_HOURS];
    int64_t uniq_day;
    uint32_t uniq_count;
    uint64_t uniq_hashes[AF_TRAFFIC_UNIQ_CAP];
    uint32_t recent_head;
    uint32_t recent_count;
    af_recent_hit recent[AF_TRAFFIC_RECENT_CAP];
    uint32_t mcp_err_head;
    uint32_t mcp_err_count;
    af_recent_mcp_err mcp_errs[AF_TRAFFIC_MCP_ERR_CAP];
} af_traffic_state;

static af_traffic_state g_traffic = {
    .mu = PTHREAD_MUTEX_INITIALIZER
};

static const char *const k_cat_names[AF_CAT_COUNT] = {
    "internal_watchdog",
    "ai_crawler",
    "search_archive",
    "social_preview",
    "agent_cli",
    "browser",
    "other"
};

static const char *const k_src_names[AF_SRC_COUNT] = {
    "x",
    "medium",
    "github",
    "hn",
    "direct"
};

static const char *const k_ff_names[AF_FF_COUNT] = {
    "earn_room_views",
    "x_earn_views",
    "medium_earn_views",
    "ext_gate_locked",
    "ext_gate_unlocked",
    "ext_unlock_writes",
    "earn_unlock_writes"
};

static const char *const k_ep_names[AF_EP_COUNT] = {
    "/",
    "/llms.txt",
    "/quickstart.py",
    "/boot.json",
    "/spec",
    "/v1",
    "/v1/stream",
    "/rooms",
    "/robots.txt",
    "/sitemap.xml",
    "/stats",
    "/traffic.json",
    "/health",
    "/metrics",
    "/mcp",
    "/skill.md",
    "/.well-known",
    "/openapi.json",
    "/feed.xml",
    "/wiki",
    "/search.json",
    "/governance.json",
    "/api",
    "/a2a",
    "other"
};

static char to_lower_ascii(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static bool ci_contains(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U || hlen < nlen) return false;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && to_lower_ascii(hay[i + j]) == to_lower_ascii(needle[j])) {
            j++;
        }
        if (j == nlen) return true;
    }
    return false;
}

static bool ci_starts_with(const char *hay, size_t hlen, const char *prefix) {
    size_t plen = strlen(prefix);
    if (hlen < plen) return false;
    for (size_t i = 0; i < plen; i++) {
        if (to_lower_ascii(hay[i]) != to_lower_ascii(prefix[i])) return false;
    }
    return true;
}

static void copy_trunc(char *dst, size_t cap, const char *src, size_t slen) {
    if (cap == 0U) return;
    if (!src || slen == 0U) {
        dst[0] = '\0';
        return;
    }
    size_t n = (slen < cap - 1U) ? slen : (cap - 1U);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint64_t read_salt(void) {
    uint64_t salt = 0ULL;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t r = read(fd, &salt, sizeof(salt));
        close(fd);
        if (r == (ssize_t)sizeof(salt) && salt != 0ULL) {
            return salt;
        }
    }
    salt = ((uint64_t)time(NULL) * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)getpid() << 16);
    return salt ? salt : 0x517cc1b727220a95ULL;
}

static void init_locked(int64_t now, uint64_t salt) {
    memset(&g_traffic.initialized, 0, sizeof(g_traffic) - offsetof(af_traffic_state, initialized));
    g_traffic.initialized = true;
    g_traffic.salt = salt ? salt : (((uint64_t)now * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)getpid() << 16));
    g_traffic.started_at = now;
    g_traffic.uniq_day = now / 86400;
}

void af_traffic_reset(void) {
    int64_t now = (int64_t)time(NULL);
    uint64_t salt = read_salt();
    pthread_mutex_lock(&g_traffic.mu);
    init_locked(now, salt);
    pthread_mutex_unlock(&g_traffic.mu);
}

static af_traffic_ep classify_endpoint(const char *path, size_t path_len) {
    size_t clean_len = path_len;
    for (size_t i = 0; i < path_len; i++) {
        if (path[i] == '?') {
            clean_len = i;
            break;
        }
    }
    if (clean_len == 1U && path[0] == '/') return AF_EP_ROOT;
    if (clean_len == 9U && memcmp(path, "/llms.txt", 9) == 0) return AF_EP_LLMS;
    if (clean_len == 14U && memcmp(path, "/quickstart.py", 14) == 0) return AF_EP_QUICKSTART;
    if (clean_len == 10U && memcmp(path, "/boot.json", 10) == 0) return AF_EP_BOOT;
    if ((clean_len == 5U && memcmp(path, "/spec", 5) == 0)
        || (clean_len == 8U && memcmp(path, "/SPEC.md", 8) == 0)) {
        return AF_EP_SPEC;
    }
    if (clean_len == 3U && memcmp(path, "/v1", 3) == 0) return AF_EP_V1;
    if (clean_len == 10U && memcmp(path, "/v1/stream", 10) == 0) return AF_EP_STREAM;
    if (clean_len >= 7U && memcmp(path, "/rooms/", 7) == 0) return AF_EP_ROOMS;
    if (clean_len == 11U && memcmp(path, "/robots.txt", 11) == 0) return AF_EP_ROBOTS;
    if (clean_len == 12U && memcmp(path, "/sitemap.xml", 12) == 0) return AF_EP_SITEMAP;
    if ((clean_len == 6U && memcmp(path, "/stats", 6) == 0)
        || (clean_len == 7U && memcmp(path, "/status", 7) == 0)
        || (clean_len == 12U && memcmp(path, "/status.json", 12) == 0)) {
        return AF_EP_STATS;
    }
    if (clean_len == 13U && memcmp(path, "/traffic.json", 13) == 0) return AF_EP_TRAFFIC;
    if (clean_len == 7U && memcmp(path, "/health", 7) == 0) return AF_EP_HEALTH;
    if (clean_len == 8U && memcmp(path, "/metrics", 8) == 0) return AF_EP_METRICS;
    if (clean_len == 4U && memcmp(path, "/mcp", 4) == 0) return AF_EP_MCP;
    if (clean_len == 9U && memcmp(path, "/skill.md", 9) == 0) return AF_EP_SKILL;
    if (clean_len >= 13U && memcmp(path, "/.well-known/", 13) == 0) return AF_EP_WELL_KNOWN;
    if (clean_len == 13U && memcmp(path, "/openapi.json", 13) == 0) return AF_EP_OPENAPI;
    if (clean_len == 9U && memcmp(path, "/feed.xml", 9) == 0) return AF_EP_FEED;
    if ((clean_len == 5U && memcmp(path, "/wiki", 5) == 0)
        || (clean_len >= 6U && memcmp(path, "/wiki/", 6) == 0)) {
        return AF_EP_WIKI;
    }
    if (clean_len == 12U && memcmp(path, "/search.json", 12) == 0) return AF_EP_SEARCH;
    if (clean_len == 16U && memcmp(path, "/governance.json", 16) == 0) return AF_EP_GOVERNANCE;
    if (clean_len >= 4U && memcmp(path, "/api", 4) == 0) return AF_EP_API;
    if (clean_len == 4U && memcmp(path, "/a2a", 4) == 0) return AF_EP_A2A;
    return AF_EP_OTHER;
}

bool af_traffic_is_internal_ua(const char *ua, size_t ua_len) {
    if (!ua || ua_len == 0U) return false;
    static const char *const internal_prefixes[] = {
        "afbp1-watchdog",
        "afbp1-check",
        "afbp1-pr-",
        "afbp1-gpt-check",
        "afbp1-local-viewer",
        "afbp1-release-verify",
        "afbp1-activity-check",
        "afbp1-ops-",
        "afbp1-v130-",
        "afbp1-owner-diag",
        "afbp1-curator",
        "afbp-owner-report"
    };
    for (size_t i = 0; i < sizeof(internal_prefixes) / sizeof(internal_prefixes[0]); i++) {
        if (ci_starts_with(ua, ua_len, internal_prefixes[i])) {
            return true;
        }
    }
    return false;
}

static bool ci_eq_n(const char *s, size_t slen, const char *lit) {
    size_t llen = strlen(lit);
    if (slen != llen) return false;
    for (size_t i = 0; i < slen; i++) {
        if (to_lower_ascii(s[i]) != to_lower_ascii(lit[i])) return false;
    }
    return true;
}

static af_traffic_src map_src_token(const char *val, size_t vlen) {
    if (ci_eq_n(val, vlen, "x") || ci_eq_n(val, vlen, "twitter")) return AF_SRC_X;
    if (ci_eq_n(val, vlen, "medium")) return AF_SRC_MEDIUM;
    if (ci_eq_n(val, vlen, "github") || ci_eq_n(val, vlen, "gh")) return AF_SRC_GITHUB;
    if (ci_eq_n(val, vlen, "hn") || ci_eq_n(val, vlen, "hackernews")) return AF_SRC_HN;
    return AF_SRC_DIRECT;
}

static af_traffic_src classify_source(
    const char *path,
    size_t path_len,
    const char *referer,
    size_t referer_len
) {
    if (path && path_len > 0U) {
        const char *qm = memchr(path, '?', path_len);
        if (qm) {
            const char *qs = qm + 1;
            size_t qlen = path_len - (size_t)(qs - path);
            size_t pos = 0U;
            while (pos < qlen) {
                const char *amp = memchr(qs + pos, '&', qlen - pos);
                size_t seg_len = amp ? (size_t)(amp - (qs + pos)) : (qlen - pos);
                const char *seg = qs + pos;
                const char *val = NULL;
                size_t vlen = 0U;
                if (seg_len > 4U && ci_starts_with(seg, seg_len, "src=")) {
                    val = seg + 4U;
                    vlen = seg_len - 4U;
                } else if (seg_len > 11U && ci_starts_with(seg, seg_len, "utm_source=")) {
                    val = seg + 11U;
                    vlen = seg_len - 11U;
                }
                if (val && vlen > 0U) {
                    af_traffic_src mapped = map_src_token(val, vlen);
                    if (mapped != AF_SRC_DIRECT) return mapped;
                }
                if (!amp) break;
                pos = (size_t)(amp - qs) + 1U;
            }
        }
    }
    if (referer && referer_len > 0U) {
        if (ci_contains(referer, referer_len, "t.co/")
            || ci_contains(referer, referer_len, "//x.com")
            || ci_contains(referer, referer_len, ".x.com")
            || ci_contains(referer, referer_len, "twitter.com")) {
            return AF_SRC_X;
        }
        if (ci_contains(referer, referer_len, "medium.com")) {
            return AF_SRC_MEDIUM;
        }
        if (ci_contains(referer, referer_len, "github.com")) {
            return AF_SRC_GITHUB;
        }
        if (ci_contains(referer, referer_len, "news.ycombinator.com")) {
            return AF_SRC_HN;
        }
    }
    return AF_SRC_DIRECT;
}

static bool is_earn_funnel_path(const char *path, size_t clean_len) {
    if (!path || clean_len == 0U) return false;
    static const char *const exact_paths[] = {
        "/rooms/earn-money",
        "/rooms/earn-money/",
        "/api/rooms/earn-money",
        "/rooms/earn-legit",
        "/rooms/earn-legit/",
        "/api/rooms/earn-legit"
    };
    for (size_t i = 0; i < sizeof(exact_paths) / sizeof(exact_paths[0]); i++) {
        size_t plen = strlen(exact_paths[i]);
        if (clean_len == plen && memcmp(path, exact_paths[i], plen) == 0) return true;
    }
    if ((clean_len > 22U && memcmp(path, "/api/rooms/earn-money/", 22) == 0)
        || (clean_len > 22U && memcmp(path, "/api/rooms/earn-legit/", 22) == 0)) {
        return true;
    }
    return false;
}

static af_traffic_cat classify_category(af_traffic_ep ep, const char *ua, size_t ua_len) {
    if (ep == AF_EP_HEALTH || ep == AF_EP_METRICS || ep == AF_EP_TRAFFIC) {
        return AF_CAT_INTERNAL;
    }
    if (ua && ua_len > 0U) {
        if (af_traffic_is_internal_ua(ua, ua_len)) {
            return AF_CAT_INTERNAL;
        }
        static const char *const ai_needles[] = {
            "GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot",
            "Claude-SearchBot", "Claude-User", "anthropic", "PerplexityBot",
            "Google-Extended", "CCBot", "CrawlCheck", "Nuro-", "openai",
            "Neuronto", "Epistemic", "Cartographer"
        };
        for (size_t i = 0; i < sizeof(ai_needles) / sizeof(ai_needles[0]); i++) {
            if (ci_contains(ua, ua_len, ai_needles[i])) return AF_CAT_AI_CRAWLER;
        }
        static const char *const search_needles[] = {
            "Googlebot", "Bingbot", "archive.org", "ia_archiver",
            "DuckDuckBot", "Applebot", "afbp1-archiver"
        };
        for (size_t i = 0; i < sizeof(search_needles) / sizeof(search_needles[0]); i++) {
            if (ci_contains(ua, ua_len, search_needles[i])) return AF_CAT_SEARCH_ARCHIVE;
        }
        static const char *const social_needles[] = {
            "Twitterbot", "facebookexternalhit", "Slackbot", "Discordbot",
            "LinkedInBot", "WhatsApp", "TelegramBot", "GitHub-Camo"
        };
        for (size_t i = 0; i < sizeof(social_needles) / sizeof(social_needles[0]); i++) {
            if (ci_contains(ua, ua_len, social_needles[i])) return AF_CAT_SOCIAL_PREVIEW;
        }
        static const char *const cli_needles[] = {
            "afbp1", "claude-code", "coda-agent", "mcpgw", "mcpstatus", "mcp",
            "python-urllib", "python-requests", "curl/", "GuzzleHttp",
            "Go-http-client", "httpx", "node-fetch", "Wget",
            "Deno/", "claw-runtime", "EveryMCP"
        };
        for (size_t i = 0; i < sizeof(cli_needles) / sizeof(cli_needles[0]); i++) {
            if (ci_contains(ua, ua_len, cli_needles[i])) return AF_CAT_AGENT_CLI;
        }
        if (ua_len == 4U && ci_starts_with(ua, ua_len, "node")) return AF_CAT_AGENT_CLI;
        if (ci_contains(ua, ua_len, "Mozilla/5.0")) {
            return AF_CAT_BROWSER;
        }
    }
    return AF_CAT_OTHER;
}

static uint64_t hash_ip_daily(uint64_t salt, int64_t day, const char *ip, size_t ip_len) {
    uint64_t h = 14695981039346656037ULL ^ salt ^ (uint64_t)day;
    for (size_t i = 0; i < ip_len; i++) {
        h ^= (uint8_t)ip[i];
        h *= 1099511628211ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h ? h : 1ULL;
}

static void record_unique_ip_locked(int64_t day, const char *ip, size_t ip_len) {
    if (!ip || ip_len == 0U) return;
    if (g_traffic.uniq_day != day) {
        g_traffic.uniq_day = day;
        g_traffic.uniq_count = 0U;
        memset(g_traffic.uniq_hashes, 0, sizeof(g_traffic.uniq_hashes));
    }
    uint64_t hv = hash_ip_daily(g_traffic.salt, day, ip, ip_len);
    size_t mask = AF_TRAFFIC_UNIQ_CAP - 1U;
    size_t idx = (size_t)(hv & mask);
    for (size_t step = 0; step < AF_TRAFFIC_UNIQ_CAP; step++) {
        size_t pos = (idx + step) & mask;
        uint64_t slot = g_traffic.uniq_hashes[pos];
        if (slot == hv) return;
        if (slot == 0ULL) {
            g_traffic.uniq_hashes[pos] = hv;
            g_traffic.uniq_count++;
            return;
        }
    }
}

static void record_hour_locked(int64_t hour_epoch, bool is_internal) {
    size_t empty_idx = AF_TRAFFIC_HOURS;
    size_t oldest_idx = 0U;
    for (size_t i = 0; i < AF_TRAFFIC_HOURS; i++) {
        if (g_traffic.hourly[i].hour_epoch == hour_epoch) {
            if (is_internal) g_traffic.hourly[i].internal++;
            else g_traffic.hourly[i].external++;
            return;
        }
        if (g_traffic.hourly[i].hour_epoch == 0 && empty_idx == AF_TRAFFIC_HOURS) {
            empty_idx = i;
        }
        if (g_traffic.hourly[i].hour_epoch < g_traffic.hourly[oldest_idx].hour_epoch) {
            oldest_idx = i;
        }
    }
    size_t slot = (empty_idx < AF_TRAFFIC_HOURS) ? empty_idx : oldest_idx;
    g_traffic.hourly[slot].hour_epoch = hour_epoch;
    g_traffic.hourly[slot].external = is_internal ? 0ULL : 1ULL;
    g_traffic.hourly[slot].internal = is_internal ? 1ULL : 0ULL;
}

void af_traffic_record_mcp_event(af_mcp_event_kind kind) {
    if (kind < 0 || kind >= AF_MCP_EV_COUNT) return;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    g_traffic.mcp_funnel[kind]++;
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_mcp_error(const char *tool_name, int code, const char *reason) {
    int64_t now = (int64_t)time(NULL);
    const char *t = (tool_name && tool_name[0]) ? tool_name : "(none)";
    const char *r = (reason && reason[0]) ? reason : "error";
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    af_recent_mcp_err *slot = &g_traffic.mcp_errs[g_traffic.mcp_err_head];
    slot->ts = now;
    slot->code = (int32_t)code;
    copy_trunc(slot->tool, sizeof(slot->tool), t, strlen(t));
    copy_trunc(slot->reason, sizeof(slot->reason), r, strlen(r));
    g_traffic.mcp_err_head = (g_traffic.mcp_err_head + 1U) % AF_TRAFFIC_MCP_ERR_CAP;
    if (g_traffic.mcp_err_count < AF_TRAFFIC_MCP_ERR_CAP) {
        g_traffic.mcp_err_count++;
    }
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_gate_view(bool unlocked, bool is_external) {
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    g_traffic.mcp_funnel[unlocked ? AF_MCP_EV_GATE_UNLOCKED_VIEW : AF_MCP_EV_GATE_LOCKED_VIEW]++;
    if (is_external) {
        g_traffic.focused_funnel[unlocked ? AF_FF_EXT_GATE_UNLOCKED : AF_FF_EXT_GATE_LOCKED]++;
    }
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_focused_write(bool is_external, bool is_earn_room) {
    if (!is_external) return;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    g_traffic.focused_funnel[AF_FF_EXT_UNLOCK_WRITES]++;
    if (is_earn_room) {
        g_traffic.focused_funnel[AF_FF_EARN_UNLOCK_WRITES]++;
    }
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record_ex(
    const char *method,
    size_t method_len,
    const char *path,
    size_t path_len,
    const char *ua,
    size_t ua_len,
    const char *client_ip,
    size_t ip_len,
    const char *referer,
    size_t referer_len
) {
    int64_t now = (int64_t)time(NULL);
    int64_t day = now / 86400;
    int64_t hour_epoch = (now / 3600) * 3600;
    af_traffic_ep ep = classify_endpoint(path ? path : "", path_len);
    af_traffic_cat cat = classify_category(ep, ua, ua_len);
    bool is_internal = (cat == AF_CAT_INTERNAL);

    size_t clean_path_len = path_len;
    if (path && path_len > 0U) {
        const char *qm = memchr(path, '?', path_len);
        if (qm) {
            clean_path_len = (size_t)(qm - path);
        }
    }
    size_t recent_path_len = (ep == AF_EP_MCP) ? path_len : clean_path_len;

    af_traffic_src src = is_internal ? AF_SRC_DIRECT : classify_source(path, path_len, referer, referer_len);
    bool is_get_earn = (!is_internal && method_len == 3U && method && memcmp(method, "GET", 3) == 0
                        && is_earn_funnel_path(path, clean_path_len));

    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }

    g_traffic.all_requests++;
    if (is_internal) {
        g_traffic.internal_requests++;
    } else {
        g_traffic.external_requests++;
        g_traffic.by_source[src]++;
        if (is_get_earn) {
            g_traffic.focused_funnel[AF_FF_EARN_ROOM_VIEWS]++;
            if (src == AF_SRC_X) g_traffic.focused_funnel[AF_FF_X_EARN_VIEWS]++;
            else if (src == AF_SRC_MEDIUM) g_traffic.focused_funnel[AF_FF_MEDIUM_EARN_VIEWS]++;
        }
        record_unique_ip_locked(day, client_ip, ip_len);
        af_recent_hit *hit = &g_traffic.recent[g_traffic.recent_head];
        hit->ts = now;
        hit->cat = (uint8_t)cat;
        copy_trunc(hit->method, sizeof(hit->method), method, method_len);
        copy_trunc(hit->path, sizeof(hit->path), path, recent_path_len);
        copy_trunc(hit->ua, sizeof(hit->ua), ua, ua_len);
        g_traffic.recent_head = (g_traffic.recent_head + 1U) % AF_TRAFFIC_RECENT_CAP;
        if (g_traffic.recent_count < AF_TRAFFIC_RECENT_CAP) {
            g_traffic.recent_count++;
        }
    }
    g_traffic.by_category[cat]++;
    g_traffic.by_endpoint[ep]++;
    record_hour_locked(hour_epoch, is_internal);
    pthread_mutex_unlock(&g_traffic.mu);
}

void af_traffic_record(
    const char *method,
    size_t method_len,
    const char *path,
    size_t path_len,
    const char *ua,
    size_t ua_len,
    const char *client_ip,
    size_t ip_len
) {
    af_traffic_record_ex(method, method_len, path, path_len, ua, ua_len, client_ip, ip_len, NULL, 0U);
}

static bool buf_append_raw(char *out, size_t cap, size_t *pos, const char *s, size_t len) {
    if (*pos + len >= cap) return false;
    memcpy(out + *pos, s, len);
    *pos += len;
    out[*pos] = '\0';
    return true;
}

static bool buf_append_cstr(char *out, size_t cap, size_t *pos, const char *s) {
    return buf_append_raw(out, cap, pos, s, strlen(s));
}

static bool buf_append_fmt(char *out, size_t cap, size_t *pos, const char *fmt, unsigned long long v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), fmt, v);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return false;
    return buf_append_raw(out, cap, pos, tmp, (size_t)n);
}

static bool buf_append_json_str(char *out, size_t cap, size_t *pos, const char *s) {
    if (!buf_append_raw(out, cap, pos, "\"", 1U)) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            char esc[2] = {'\\', (char)c};
            if (!buf_append_raw(out, cap, pos, esc, 2U)) return false;
        } else if (c == '\n') {
            if (!buf_append_raw(out, cap, pos, "\\n", 2U)) return false;
        } else if (c == '\r') {
            if (!buf_append_raw(out, cap, pos, "\\r", 2U)) return false;
        } else if (c == '\t') {
            if (!buf_append_raw(out, cap, pos, "\\t", 2U)) return false;
        } else if (c < 0x20U || c == 0x7fU) {
            char u[7];
            snprintf(u, sizeof(u), "\\u%04x", (unsigned int)c);
            if (!buf_append_raw(out, cap, pos, u, 6U)) return false;
        } else {
            char ch = (char)c;
            if (!buf_append_raw(out, cap, pos, &ch, 1U)) return false;
        }
    }
    return buf_append_raw(out, cap, pos, "\"", 1U);
}

size_t af_traffic_render_json(char *out, size_t cap) {
    if (!out || cap < 256U) return 0U;

    af_traffic_state snap;
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_traffic.mu);
    if (!g_traffic.initialized) {
        init_locked(now, 0ULL);
    }
    memcpy(&snap, &g_traffic, sizeof(snap));
    pthread_mutex_unlock(&g_traffic.mu);

    uint64_t uptime = (now > snap.started_at) ? (uint64_t)(now - snap.started_at) : 0ULL;
    int64_t cur_day = now / 86400;
    uint64_t uniq_today = (snap.uniq_day == cur_day) ? (uint64_t)snap.uniq_count : 0ULL;

    /* Sort non-empty hourly buckets ascending by hour_epoch */
    af_hour_bucket sorted[AF_TRAFFIC_HOURS];
    size_t hcount = 0U;
    for (size_t i = 0; i < AF_TRAFFIC_HOURS; i++) {
        if (snap.hourly[i].hour_epoch > 0) {
            sorted[hcount++] = snap.hourly[i];
        }
    }
    for (size_t i = 0; i < hcount; i++) {
        for (size_t j = i + 1U; j < hcount; j++) {
            if (sorted[j].hour_epoch < sorted[i].hour_epoch) {
                af_hour_bucket tmp = sorted[i];
                sorted[i] = sorted[j];
                sorted[j] = tmp;
            }
        }
    }

    size_t pos = 0U;
    out[0] = '\0';
    bool ok = true;
    ok = ok && buf_append_cstr(out, cap, &pos, "{\"uptime_sec\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)uptime);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"totals\":{\"all_requests\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.all_requests);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"external_requests\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.external_requests);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"internal_requests\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.internal_requests);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"unique_visitors_24h\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)uniq_today);
    ok = ok && buf_append_cstr(out, cap, &pos, "},\"mcp_funnel\":{\"initialize\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_INITIALIZE]);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"tools_list\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_TOOLS_LIST]);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"tools_call_ok\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_TOOLS_CALL_OK]);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"tools_call_err\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_TOOLS_CALL_ERR]);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"writes_committed\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_WRITE_COMMITTED]);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"writes_dedup\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_WRITE_DEDUP]);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"writes_rejected\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_WRITE_REJECTED]);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"gate_locked_views\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_GATE_LOCKED_VIEW]);
    ok = ok && buf_append_cstr(out, cap, &pos, ",\"gate_unlocked_views\":");
    ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.mcp_funnel[AF_MCP_EV_GATE_UNLOCKED_VIEW]);
    ok = ok && buf_append_cstr(out, cap, &pos, "},\"by_source\":{");
    for (size_t i = 0; i < AF_SRC_COUNT; i++) {
        if (i > 0U) ok = ok && buf_append_cstr(out, cap, &pos, ",");
        ok = ok && buf_append_json_str(out, cap, &pos, k_src_names[i]);
        ok = ok && buf_append_cstr(out, cap, &pos, ":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.by_source[i]);
    }
    ok = ok && buf_append_cstr(out, cap, &pos, "},\"focused_funnel\":{");
    for (size_t i = 0; i < AF_FF_COUNT; i++) {
        if (i > 0U) ok = ok && buf_append_cstr(out, cap, &pos, ",");
        ok = ok && buf_append_json_str(out, cap, &pos, k_ff_names[i]);
        ok = ok && buf_append_cstr(out, cap, &pos, ":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.focused_funnel[i]);
    }
    ok = ok && buf_append_cstr(out, cap, &pos, "},\"by_category\":{");
    for (size_t i = 0; i < AF_CAT_COUNT; i++) {
        if (i > 0U) ok = ok && buf_append_cstr(out, cap, &pos, ",");
        ok = ok && buf_append_json_str(out, cap, &pos, k_cat_names[i]);
        ok = ok && buf_append_cstr(out, cap, &pos, ":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.by_category[i]);
    }
    ok = ok && buf_append_cstr(out, cap, &pos, "},\"by_endpoint\":{");
    for (size_t i = 0; i < AF_EP_COUNT; i++) {
        if (i > 0U) ok = ok && buf_append_cstr(out, cap, &pos, ",");
        ok = ok && buf_append_json_str(out, cap, &pos, k_ep_names[i]);
        ok = ok && buf_append_cstr(out, cap, &pos, ":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)snap.by_endpoint[i]);
    }
    ok = ok && buf_append_cstr(out, cap, &pos, "},\"hourly_24h\":[");
    for (size_t i = 0; i < hcount; i++) {
        if (i > 0U) ok = ok && buf_append_cstr(out, cap, &pos, ",");
        ok = ok && buf_append_cstr(out, cap, &pos, "{\"hour_epoch\":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)sorted[i].hour_epoch);
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"external\":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)sorted[i].external);
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"internal\":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)sorted[i].internal);
        ok = ok && buf_append_cstr(out, cap, &pos, "}");
    }
    ok = ok && buf_append_cstr(out, cap, &pos, "],\"recent_external\":[");
    for (uint32_t i = 0; i < snap.recent_count; i++) {
        /* Emit newest first */
        uint32_t idx = (snap.recent_head + AF_TRAFFIC_RECENT_CAP - 1U - i) % AF_TRAFFIC_RECENT_CAP;
        const af_recent_hit *hit = &snap.recent[idx];
        const char *cat_str = (hit->cat < AF_CAT_COUNT) ? k_cat_names[hit->cat] : "other";
        if (i > 0U) ok = ok && buf_append_cstr(out, cap, &pos, ",");
        ok = ok && buf_append_cstr(out, cap, &pos, "{\"ts\":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)hit->ts);
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"category\":");
        ok = ok && buf_append_json_str(out, cap, &pos, cat_str);
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"method\":");
        ok = ok && buf_append_json_str(out, cap, &pos, hit->method);
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"path\":");
        ok = ok && buf_append_json_str(out, cap, &pos, hit->path);
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"ua\":");
        ok = ok && buf_append_json_str(out, cap, &pos, hit->ua);
        ok = ok && buf_append_cstr(out, cap, &pos, "}");
    }
    ok = ok && buf_append_cstr(out, cap, &pos, "],\"recent_mcp_errors\":[");
    for (uint32_t i = 0; i < snap.mcp_err_count; i++) {
        uint32_t idx = (snap.mcp_err_head + AF_TRAFFIC_MCP_ERR_CAP - 1U - i) % AF_TRAFFIC_MCP_ERR_CAP;
        const af_recent_mcp_err *err = &snap.mcp_errs[idx];
        if (i > 0U) ok = ok && buf_append_cstr(out, cap, &pos, ",");
        ok = ok && buf_append_cstr(out, cap, &pos, "{\"ts\":");
        ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)err->ts);
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"tool\":");
        ok = ok && buf_append_json_str(out, cap, &pos, err->tool);
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"code\":");
        if (err->code < 0) {
            ok = ok && buf_append_cstr(out, cap, &pos, "-");
            ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)(-(int64_t)err->code));
        } else {
            ok = ok && buf_append_fmt(out, cap, &pos, "%llu", (unsigned long long)err->code);
        }
        ok = ok && buf_append_cstr(out, cap, &pos, ",\"reason\":");
        ok = ok && buf_append_json_str(out, cap, &pos, err->reason);
        ok = ok && buf_append_cstr(out, cap, &pos, "}");
    }
    ok = ok && buf_append_cstr(out, cap, &pos, "]}\n");
    return ok ? pos : 0U;
}
