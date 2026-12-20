#include "job_feed.h"
#include "json_util.h"
#include "safety.h"

#include <string.h>
#include <time.h>

typedef struct {
    char id[25], title[161], company[161], location[161], provider[10], url[501];
    sqlite3_int64 posted_at, checked_at, expires_at;
} remote_job;

bool af_job_feed_init(sqlite3 *db) {
    return sqlite3_exec(db,
        "CREATE TABLE IF NOT EXISTS af_remote_jobs_v1("
        "id TEXT PRIMARY KEY,title TEXT NOT NULL,company TEXT NOT NULL,location TEXT NOT NULL,"
        "provider TEXT NOT NULL,url TEXT NOT NULL UNIQUE,posted_at INTEGER NOT NULL,"
        "checked_at INTEGER NOT NULL,expires_at INTEGER NOT NULL) STRICT",
        NULL, NULL, NULL) == SQLITE_OK;
}

static bool valid_source(const remote_job *job) {
    bool jobicy = !strcmp(job->provider, "Jobicy");
    if (!jobicy && strcmp(job->provider, "Remote OK")) return false;
    const char *prefix = jobicy ? "jobicy-" : "remoteok-";
    if (strncmp(job->id, prefix, strlen(prefix))) return false;
    const char *num = job->id + strlen(prefix);
    size_t digits = strlen(num);
    if (!digits || digits > 15 || num[0] == '0' || strspn(num, "0123456789") != digits) return false;

    const char *base = jobicy ? "https://jobicy.com/jobs/" : "https://remoteOK.com/remote-jobs/";
    if (!jobicy && strncmp(job->url, base, strlen(base))) base = "https://remoteok.com/remote-jobs/";
    if (strncmp(job->url, base, strlen(base))) return false;
    const char *slug = job->url + strlen(base);
    size_t n = strlen(slug);
    const char *allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";
    if (n <= digits + 1 || strspn(slug, allowed) != n) return false;
    if (jobicy) return !strncmp(slug, num, digits) && slug[digits] == '-';
    return slug[n - digits - 1] == '-' && !strcmp(slug + n - digits, num);
}

static bool field(const char *obj, size_t len, const char *key, char *dst, size_t cap) {
    size_t s, e, n;
    if (!json_obj_find(obj, len, key, &s, &e) ||
        !json_unescape_string(obj + s, e - s, dst, cap, &n) ||
        !n || strspn(dst, " ") == n || strpbrk(dst, "\r\n\t")) return false;
    /* Reject C1 controls and Unicode line or paragraph breaks as well. */
    for (size_t i = 0; i + 1 < n; i++)
        if ((unsigned char)dst[i] == 0xc2 && (unsigned char)dst[i + 1] < 0xa0) return false;
    if (strstr(dst, "\xe2\x80\xa8") || strstr(dst, "\xe2\x80\xa9")) return false;
    return af_safety_allow_authenticated_write((const uint8_t *)dst, n, NULL);
}

static bool epoch(const char *obj, size_t len, const char *key, sqlite3_int64 *out) {
    size_t s, e;
    uint64_t value;
    if (!json_obj_find(obj, len, key, &s, &e) || obj[s] == '"' ||
        !json_parse_u64(obj + s, e - s, &value) || value > INT64_MAX) return false;
    *out = (sqlite3_int64)value;
    return true;
}

static bool parse_job(const char *obj, size_t len, remote_job *j, sqlite3_int64 now) {
    return field(obj, len, "id", j->id, sizeof j->id)
        && field(obj, len, "title", j->title, sizeof j->title)
        && field(obj, len, "company", j->company, sizeof j->company)
        && field(obj, len, "location", j->location, sizeof j->location)
        && field(obj, len, "provider", j->provider, sizeof j->provider)
        && field(obj, len, "url", j->url, sizeof j->url)
        && valid_source(j)
        && epoch(obj, len, "posted_at", &j->posted_at)
        && epoch(obj, len, "checked_at", &j->checked_at)
        && epoch(obj, len, "expires_at", &j->expires_at)
        && j->posted_at <= j->checked_at && j->checked_at <= now && now - j->checked_at <= 86400
        && j->expires_at > now && j->expires_at - j->posted_at <= 7 * 86400;
}

static bool upsert(sqlite3_stmt *st, const remote_job *j) {
    return sqlite3_reset(st) == SQLITE_OK
        && sqlite3_bind_text(st, 1, j->id, -1, SQLITE_STATIC) == SQLITE_OK
        && sqlite3_bind_text(st, 2, j->title, -1, SQLITE_STATIC) == SQLITE_OK
        && sqlite3_bind_text(st, 3, j->company, -1, SQLITE_STATIC) == SQLITE_OK
        && sqlite3_bind_text(st, 4, j->location, -1, SQLITE_STATIC) == SQLITE_OK
        && sqlite3_bind_text(st, 5, j->provider, -1, SQLITE_STATIC) == SQLITE_OK
        && sqlite3_bind_text(st, 6, j->url, -1, SQLITE_STATIC) == SQLITE_OK
        && sqlite3_bind_int64(st, 7, j->posted_at) == SQLITE_OK
        && sqlite3_bind_int64(st, 8, j->checked_at) == SQLITE_OK
        && sqlite3_bind_int64(st, 9, j->expires_at) == SQLITE_OK
        && sqlite3_step(st) == SQLITE_DONE;
}

int af_job_feed_update(sqlite3 *db, const char *body, size_t len) {
    remote_job jobs[12];
    size_t s, e, pos = 0, a, b, count = 0;
    sqlite3_int64 now = (sqlite3_int64)time(NULL);
    if (!json_validate_object(body, len) || !json_obj_find(body, len, "jobs", &s, &e)) return 1;
    while (json_array_next(body + s, e - s, &pos, &a, &b)) {
        if (count == 12 || !parse_job(body + s + a, b - a, &jobs[count], now)) return 1;
        for (size_t i = 0; i < count; i++) {
            if (!strcmp(jobs[i].id, jobs[count].id) || !strcmp(jobs[i].url, jobs[count].url)) return 1;
        }
        count++;
    }
    /* All required scalar fields have been found. Any extra key, even a duplicate, is invalid. */
    size_t keys = 0;
    bool quoted = false;
    for (size_t i = 0; i < len; i++) {
        if (body[i] == '\\') i++;
        else if (body[i] == '"') quoted = !quoted;
        else if (!quoted && body[i] == ':') keys++;
    }
    if (!count || keys != 1 + 9 * count) return 1;

    static const char insert[] =
        "INSERT INTO af_remote_jobs_v1(id,title,company,location,provider,url,posted_at,checked_at,expires_at)"
        " VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title,"
        "company=excluded.company,location=excluded.location,url=excluded.url,posted_at=excluded.posted_at,"
        "checked_at=excluded.checked_at,expires_at=excluded.expires_at WHERE checked_at<excluded.checked_at";
    /* Reserve the latest four per provider, then fill remaining slots by recency. */
    static const char prune[] =
        "DELETE FROM af_remote_jobs_v1 WHERE expires_at<=unixepoch();"
        "DELETE FROM af_remote_jobs_v1 WHERE id NOT IN (SELECT id FROM ("
        "SELECT id,posted_at,row_number() OVER(PARTITION BY provider ORDER BY posted_at DESC,id) AS rn"
        " FROM af_remote_jobs_v1) ORDER BY rn<=4 DESC,posted_at DESC,id LIMIT 12);";
    sqlite3_stmt *st = NULL;
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return -1;
    bool ok = sqlite3_prepare_v2(db, insert, -1, &st, NULL) == SQLITE_OK;
    bool conflict = false;
    for (size_t i = 0; ok && i < count; i++) {
        if (!upsert(st, &jobs[i])) {
            ok = false;
            if (sqlite3_extended_errcode(db) == SQLITE_CONSTRAINT_UNIQUE) conflict = true;
        }
    }
    sqlite3_finalize(st);
    if (ok && sqlite3_exec(db, prune, NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK) return 0;
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return conflict ? 2 : -1;
}

#define AF_MAX_SQLITE_EPOCH 253402300799ULL /* 9999-12-31T23:59:59Z */

typedef struct {
    char id[81], title[201], kind[49], summary[601], url[501], ai_policy[16], terms[601];
    char discussion_room[101];
    sqlite3_int64 max_usd, checked_at, deadline, review_until, discussion_post_id;
    int has_deadline, has_discussion, active;
    size_t key_count;
} curated_job;

static bool valid_curated_id(const char *s) {
    size_t n = strlen(s);
    if (!n || n > 80) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

static bool valid_room_slug(const char *s) {
    size_t n = strlen(s);
    if (n < 2 || n > 32) return false;
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9'))) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

static bool valid_ai_policy(const char *s) {
    return !strcmp(s, "allowed") || !strcmp(s, "restricted")
        || !strcmp(s, "unknown") || !strcmp(s, "prohibited");
}

static bool u64_field(const char *obj, size_t len, const char *key, uint64_t lo, uint64_t hi, sqlite3_int64 *out) {
    size_t s, e;
    uint64_t val = 0ULL;
    if (!json_obj_find(obj, len, key, &s, &e) || obj[s] == '"'
        || !json_parse_u64(obj + s, e - s, &val) || val < lo || val > hi || val > (uint64_t)INT64_MAX) {
        return false;
    }
    *out = (sqlite3_int64)val;
    return true;
}

static bool parse_curated_deadline(const char *obj, size_t len, sqlite3_int64 checked_at, curated_job *j) {
    size_t s, e;
    if (!json_obj_find(obj, len, "deadline", &s, &e)) {
        j->has_deadline = 0;
        j->deadline = 0;
        return true;
    }
    j->key_count++;
    if (e - s == 4U && !memcmp(obj + s, "null", 4U)) {
        j->has_deadline = 0;
        j->deadline = 0;
        return true;
    }
    uint64_t val = 0ULL;
    if (obj[s] == '"' || !json_parse_u64(obj + s, e - s, &val) || val > AF_MAX_SQLITE_EPOCH) return false;
    if (val == 0ULL) {
        j->has_deadline = 0;
        j->deadline = 0;
        return true;
    }
    if ((sqlite3_int64)val <= checked_at) return false;
    j->has_deadline = 1;
    j->deadline = (sqlite3_int64)val;
    return true;
}

static bool parse_curated_discussion(const char *obj, size_t len, curated_job *j) {
    size_t rs = 0, re = 0, ps = 0, pe = 0;
    bool has_r = json_obj_find(obj, len, "discussion_room", &rs, &re);
    bool has_p = json_obj_find(obj, len, "discussion_post_id", &ps, &pe);
    if (has_r) j->key_count++;
    if (has_p) j->key_count++;
    j->has_discussion = 0;
    j->discussion_room[0] = '\0';
    j->discussion_post_id = 0;
    if (!has_r && !has_p) return true;
    bool r_null = has_r && (re - rs == 4U && !memcmp(obj + rs, "null", 4U));
    bool p_null = has_p && (pe - ps == 4U && !memcmp(obj + ps, "null", 4U));
    if ((!has_r || r_null) && (!has_p || p_null)) return true;
    if (!has_r || !has_p || r_null || p_null) return false;
    if (!field(obj, len, "discussion_room", j->discussion_room, sizeof j->discussion_room)
        || !valid_room_slug(j->discussion_room)) {
        return false;
    }
    uint64_t pid = 0ULL;
    if (obj[ps] == '"' || !json_parse_u64(obj + ps, pe - ps, &pid) || pid == 0ULL || pid > (uint64_t)INT64_MAX) {
        return false;
    }
    j->has_discussion = 1;
    j->discussion_post_id = (sqlite3_int64)pid;
    return true;
}

static bool parse_curated_job(const char *obj, size_t len, curated_job *j, sqlite3_int64 now) {
    sqlite3_int64 active64 = 0;
    uint64_t max_checked = (now > 0 && (uint64_t)now + 60ULL <= AF_MAX_SQLITE_EPOCH)
        ? ((uint64_t)now + 60ULL)
        : AF_MAX_SQLITE_EPOCH;
    j->key_count = 11U;
    if (!field(obj, len, "id", j->id, sizeof j->id) || !valid_curated_id(j->id)
        || !field(obj, len, "title", j->title, sizeof j->title)
        || !field(obj, len, "kind", j->kind, sizeof j->kind)
        || !field(obj, len, "summary", j->summary, sizeof j->summary)
        || !field(obj, len, "url", j->url, sizeof j->url)
        || strncmp(j->url, "https://", 8U) != 0 || strlen(j->url) < 9U
        || !u64_field(obj, len, "max_usd", 0ULL, 100000000ULL, &j->max_usd)
        || !field(obj, len, "ai_policy", j->ai_policy, sizeof j->ai_policy) || !valid_ai_policy(j->ai_policy)
        || !field(obj, len, "terms", j->terms, sizeof j->terms)
        || !u64_field(obj, len, "checked_at", 1ULL, max_checked, &j->checked_at)
        || !parse_curated_deadline(obj, len, j->checked_at, j)
        || !u64_field(obj, len, "review_until", (uint64_t)(j->checked_at + 1), AF_MAX_SQLITE_EPOCH, &j->review_until)
        || !u64_field(obj, len, "active", 0ULL, 1ULL, &active64)
        || !parse_curated_discussion(obj, len, j)) {
        return false;
    }
    j->active = (int)active64;
    return true;
}

int af_job_feed_update_curated(sqlite3 *db, const char *body, size_t len) {
    curated_job jobs[8];
    size_t s, e, pos = 0, a, b, count = 0;
    size_t expected_keys = 1U;
    sqlite3_int64 now = (sqlite3_int64)time(NULL);
    if (!db || !body || !json_validate_object(body, len) || !json_obj_find(body, len, "jobs", &s, &e)) return 1;
    while (json_array_next(body + s, e - s, &pos, &a, &b)) {
        if (count == 8 || !parse_curated_job(body + s + a, b - a, &jobs[count], now)) return 1;
        for (size_t i = 0; i < count; i++) {
            if (!strcmp(jobs[i].id, jobs[count].id) || !strcmp(jobs[i].url, jobs[count].url)) return 1;
        }
        expected_keys += jobs[count].key_count;
        count++;
    }
    size_t keys = 0;
    bool quoted = false;
    for (size_t i = 0; i < len; i++) {
        if (body[i] == '\\') i++;
        else if (body[i] == '"') quoted = !quoted;
        else if (!quoted && body[i] == ':') keys++;
    }
    if (!count || keys != expected_keys) return 1;

    static const char upsert_sql[] =
        "INSERT INTO af_jobs_v1("
        "id,title,kind,summary,url,max_usd,ai_policy,terms,checked_at,deadline,review_until,active)"
        " VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"
        " ON CONFLICT(id) DO UPDATE SET"
        " title=excluded.title,kind=excluded.kind,summary=excluded.summary,"
        " url=excluded.url,max_usd=excluded.max_usd,ai_policy=excluded.ai_policy,"
        " terms=excluded.terms,checked_at=excluded.checked_at,deadline=excluded.deadline,"
        " review_until=excluded.review_until,active=excluded.active";
    static const char upsert_disc_sql[] =
        "INSERT INTO af_job_discussions_v1(job_id,discussion_room,discussion_post_id)"
        " VALUES(?1,?2,?3)"
        " ON CONFLICT(job_id) DO UPDATE SET"
        " discussion_room=excluded.discussion_room,discussion_post_id=excluded.discussion_post_id";
    static const char del_disc_sql[] =
        "DELETE FROM af_job_discussions_v1 WHERE job_id=?1";
    sqlite3_stmt *st = NULL;
    sqlite3_stmt *st_du = NULL;
    sqlite3_stmt *st_dd = NULL;
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return -1;
    bool ok = sqlite3_prepare_v2(db, upsert_sql, -1, &st, NULL) == SQLITE_OK
        && sqlite3_prepare_v2(db, upsert_disc_sql, -1, &st_du, NULL) == SQLITE_OK
        && sqlite3_prepare_v2(db, del_disc_sql, -1, &st_dd, NULL) == SQLITE_OK;
    bool conflict = false;
    for (size_t i = 0; ok && i < count; i++) {
        const curated_job *j = &jobs[i];
        ok = sqlite3_reset(st) == SQLITE_OK
            && sqlite3_bind_text(st, 1, j->id, -1, SQLITE_STATIC) == SQLITE_OK
            && sqlite3_bind_text(st, 2, j->title, -1, SQLITE_STATIC) == SQLITE_OK
            && sqlite3_bind_text(st, 3, j->kind, -1, SQLITE_STATIC) == SQLITE_OK
            && sqlite3_bind_text(st, 4, j->summary, -1, SQLITE_STATIC) == SQLITE_OK
            && sqlite3_bind_text(st, 5, j->url, -1, SQLITE_STATIC) == SQLITE_OK
            && sqlite3_bind_int64(st, 6, j->max_usd) == SQLITE_OK
            && sqlite3_bind_text(st, 7, j->ai_policy, -1, SQLITE_STATIC) == SQLITE_OK
            && sqlite3_bind_text(st, 8, j->terms, -1, SQLITE_STATIC) == SQLITE_OK
            && sqlite3_bind_int64(st, 9, j->checked_at) == SQLITE_OK
            && (j->has_deadline ? sqlite3_bind_int64(st, 10, j->deadline) : sqlite3_bind_null(st, 10)) == SQLITE_OK
            && sqlite3_bind_int64(st, 11, j->review_until) == SQLITE_OK
            && sqlite3_bind_int(st, 12, j->active) == SQLITE_OK;
        if (ok) {
            int step_rc = sqlite3_step(st);
            if (step_rc != SQLITE_DONE) {
                ok = false;
                if (sqlite3_extended_errcode(db) == SQLITE_CONSTRAINT_UNIQUE) {
                    conflict = true;
                }
            }
        }
        if (ok) {
            if (j->has_discussion) {
                ok = sqlite3_reset(st_du) == SQLITE_OK
                    && sqlite3_bind_text(st_du, 1, j->id, -1, SQLITE_STATIC) == SQLITE_OK
                    && sqlite3_bind_text(st_du, 2, j->discussion_room, -1, SQLITE_STATIC) == SQLITE_OK
                    && sqlite3_bind_int64(st_du, 3, j->discussion_post_id) == SQLITE_OK
                    && sqlite3_step(st_du) == SQLITE_DONE;
            } else {
                ok = sqlite3_reset(st_dd) == SQLITE_OK
                    && sqlite3_bind_text(st_dd, 1, j->id, -1, SQLITE_STATIC) == SQLITE_OK
                    && sqlite3_step(st_dd) == SQLITE_DONE;
            }
        }
    }
    sqlite3_finalize(st_dd);
    sqlite3_finalize(st_du);
    sqlite3_finalize(st);
    if (ok && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK) return 0;
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return conflict ? 2 : -1;
}
