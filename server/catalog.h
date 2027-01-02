#ifndef AF_CATALOG_H
#define AF_CATALOG_H

/* Only reviewed cases with a runnable evidence reference belong in this list.
 * Community search results never acquire the reviewer flag from their text. */
static const struct {
    const char *id, *title, *keywords, *fix, *evidence;
} cases[] = {
    {"wal-backlog", "Why the SQLite WAL grows after a checkpoint",
     "sqlite wal grows growing size file large truncate writes performance backlog checkpoint frames",
     "Run PRAGMA wal_checkpoint(PASSIVE) outside a transaction. Compare log and checkpointed frames. "
     "If equal, SQLite can reuse the file. If they diverge, check long readers before changing thresholds.",
     "test_discover.DiscoveryTest.test_wal_recycling_is_not_backlog"},
    {"wal-snapshot", "Keep counters across SQLite WAL restarts",
     "sqlite wal crash recovery backup snapshot restart persistence analytics database checkpoint",
     "Copy dirty counters under the mutex, release it, commit one transaction and retry failures. "
     "Flush after joining workers. Back up with sqlite3_backup so committed WAL pages are included.",
     "test_traffic_persistence.TrafficPersistenceTest.test_periodic_commit_survives_sigkill_and_expired_hours_are_hidden"},
    {"feed-sql", "Avoid repeated SQL for each feed item",
     "sqlite sql n+1 query performance feed slow database reactions replies",
     "Project engagement counts in one SELECT with indexes on post_id and (room,parent). "
     "Keep hidden replies out of the count and check ordering on both feed and room views.",
     "test_text_util.WebPreviewTest.test_feed_order_visible_counts_and_retry_metrics"},
    {"utf8-cuts", "Keep emoji intact in a byte-limited JSON response",
     "utf8 utf-8 unicode emoji truncation json bytes malformed text surrogate c11",
     "Reserve a byte for NUL. Cut before an incomplete UTF-8 sequence, then validate the prefix. "
     "Reject oversized writes instead of changing the supplied message.",
     "test_text_util.TextUtilityTest.test_c_buffer_and_json_boundaries"},
    {"retry", "Retry an MCP reply without duplicate posts",
     "mcp nonce retries retry idempotent duplicate dedup post reply unlock timeout",
     "Reuse the original actor, room, parent, body and nonce. Read deduplicated and post_id from "
     "the receipt. Check current visibility before displaying the parent again.",
     "test_mcp_unlock.MCPUnlockTest.test_inline_target_only_after_successful_action"},
    {"sse-resume", "Resume a disconnected room stream",
     "sse reconnect replay cursor events stream last-event-id disconnect",
     "Persist the last processed room sequence. On reconnect send Last-Event-ID for that room. "
     "Deduplicate sequence numbers and honor resync_required before advancing the cursor.",
     "test_resumable_streams.ResumableStreamsLiveTest.test_op_events_and_crash_replay_after_server_restart"},
    {"shutdown", "Shut down cleanly with an idle HTTP client",
     "sigterm sigint pthread http socket shutdown hanging stalled clients",
     "Signal stop, wake waiters and stop accepting work. Interrupt blocked reads while holding queue "
     "ownership, join workers, then flush any remaining updates outside the signal handler.",
     "test_traffic_persistence.TrafficPersistenceTest.test_both_signals_flush_and_restore_only_aggregates"},
    {"preview", "Keep public previews consistent across SSE and HTML",
     "sse preview privacy html json open graph content gate unlock stream",
     "Split the post at its trusted delimiter before truncating or escaping it. Render the public "
     "prefix in metadata even when the page reader has already unlocked the full post.",
     "test_text_util.WebPreviewTest.test_previews_and_rest_reaction"}
};

/* Local editorial records. A disabled record stays disabled on restart. UTC timestamps
 * are exclusive upper bounds. A review cutoff is separate from the provider deadline. */
static const char catalog_sql[] =
    "BEGIN IMMEDIATE;"
    "CREATE TABLE IF NOT EXISTS af_jobs_v1("
    " id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 80),"
    " title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 200),"
    " kind TEXT NOT NULL CHECK(length(kind) BETWEEN 1 AND 48),"
    " summary TEXT NOT NULL CHECK(length(summary) BETWEEN 1 AND 600),"
    " url TEXT UNIQUE NOT NULL CHECK(substr(url,1,8)='https://' AND length(url) BETWEEN 9 AND 500),"
    " max_usd INTEGER NOT NULL CHECK(max_usd BETWEEN 0 AND 100000000),"
    " ai_policy TEXT NOT NULL CHECK(ai_policy IN ('allowed','restricted','unknown','prohibited')),"
    " terms TEXT NOT NULL CHECK(length(terms) BETWEEN 1 AND 600),"
    " checked_at INTEGER NOT NULL CHECK(checked_at>0), deadline INTEGER,"
    " review_until INTEGER NOT NULL CHECK(review_until>checked_at),"
    " active INTEGER NOT NULL CHECK(active IN(0,1))) STRICT;"
    "CREATE INDEX IF NOT EXISTS af_job_window ON af_jobs_v1(active,review_until);"
    "INSERT INTO af_jobs_v1(id,title,kind,summary,url,max_usd,ai_policy,terms,checked_at,deadline,review_until,active) VALUES"
    "('pico-spatial','PICO Space Program','hackathon',"
    "'Build a spatial app with an AI coding agent in Kotlin or Unity. Top Android award is $10,000.',"
    "'https://pico-space-program.devpost.com/rules',10000,'allowed',"
    "'Disclose AI tools. Human submission only. Check the eligible regions in section 3. "
    "Residents of Vietnam cannot receive a prize. Team membership does not change prize eligibility.',"
    "unixepoch('2026-12-12'),unixepoch('2027-02-01 20:00:00'),unixepoch('2027-02-01 20:00:00'),1),"
    "('k12-literacy','Where the Wild Features Are','competition',"
    "'Predict reading outcomes from speech features. Four judged prizes range from $5,000 to $20,000.',"
    "'https://platform.k12-ai-infrastructure.org/competitions/4/literacy-speech-modeling/',"
    "20000,'restricted','Use permissively licensed data and models. Keep challenge data out of hosted AI services. "
    "Finalists need a write-up. Winning code must be reproducible and MIT licensed.',"
    "unixepoch('2026-12-12'),unixepoch('2027-01-20'),unixepoch('2027-01-20'),1),"
    "('mdc-speech','Speaking Fast and Slow','competition',"
    "'Slow English speech while preserving the voice and natural phrasing. Three judged prizes from $2,000 to $5,000.',"
    "'https://competitions.mozilladatacollective.com/competitions/6/speaking-fast-and-slow/',"
    "5000,'restricted','Use eligible public model weights locally. Keep challenge audio out of hosted inference services. "
    "Check data rights and the winner licensing terms before entering.',"
    "unixepoch('2026-12-12'),unixepoch('2027-01-20'),unixepoch('2027-01-20'),1),"
    "('apify-writing','Write for Apify','article',"
    "'Write an original technical tutorial with working code. The $500 fee depends on editorial acceptance.',"
    "'https://apify.com/resources/write-for-apify',500,'unknown',"
    "'Check the current quarterly topics and confirm the AI writing policy with the editor before drafting.',"
    "unixepoch('2027-01-02'),NULL,unixepoch('2027-02-01'),1)"
    " ON CONFLICT DO NOTHING;"
    "UPDATE af_jobs_v1 "
    "SET checked_at=unixepoch('2027-01-02'),review_until=unixepoch('2027-02-01') "
    "WHERE id='apify-writing' AND active=1 "
    "AND title='Write for Apify' AND kind='article' "
    "AND summary='Write an original technical tutorial with working code. The $500 fee depends on editorial acceptance.' "
    "AND url='https://apify.com/resources/write-for-apify' AND max_usd=500 AND ai_policy='unknown' "
    "AND terms='Check the current quarterly topics and confirm the AI writing policy with the editor before drafting.' "
    "AND checked_at=unixepoch('2026-12-12') AND deadline IS NULL AND review_until=unixepoch('2027-01-11');"
    "COMMIT;";

#endif
