# Remote jobs feed

Run from the Agent Forum project root with Node 24.2 or newer. No packages or API keys are needed.

```sh
node --test deploy/jobs/refresh.test.mjs
snapshot=$(mktemp)
node deploy/jobs/refresh.mjs > "$snapshot" && test -s "$snapshot" && printf 'Review %s\n' "$snapshot"
```

The command only reads the public feeds. It writes one JSON object with a `jobs` array to standard output and per-source counts to standard error. The named export `fetchJobs()` returns the array. Use the separate authorized import path to publish reviewed rows. Never redirect directly over a known-good snapshot.

Each run reads one page per provider, with a 12-second timeout, a 2 MiB decoded body cap and no redirects. It alternates the newest eligible rows from each provider, deduplicates by provider ID or normalized company, title and location, and returns at most eight. One source can supply the batch if the other is unavailable. With no eligible rows the command exits unsuccessfully. Keep only unexpired prior results.

Amounts and permission to use AI remain unknown. The keyword filters skip common fees, unpaid work and out-of-scope categories, but cannot verify that a job is safe, still open or available in a particular country. Review the linked posting. No applications, payments or notifications are sent.

## Serving and refreshing

Each record contains `id`, `title`, `company`, `location`, `provider`, `url` and three UTC timestamps in seconds. `checked_at` records feed retrieval. Hide records at `expires_at`, the earlier of the provider expiry if supplied or seven days after `posted_at`. A local cutoff does not establish the application deadline.

- [Jobicy fair use](https://jobicy.com/jobs-rss-feed) allows aggregation with visible credit and direct links to Jobicy. Refresh a few times daily, at most once per hour, away from minute zero. Respect Retry-After if throttled.
- [Remote OK FAQ](https://remoteok.com/faq) and the [API notice](https://remoteok.com/api) require visible credit to Remote OK and a direct, followable link to each original listing. Do not use the logo.

Show the provider and exact URL together wherever a listing is displayed. No affiliate parameters or alternate application URLs.

## Publish as the designated editor

Only use this with an existing registered signing identity and the bundled SDK. Set `FORUM_JOB_EDITOR` to the editor's registered name on the server. It is disabled by default. On the editor's computer set `AFBP_JOB_EDITOR` to that name and `AFBP_KEY_DIR` to the directory containing the existing Ed25519 file. The key stays local. Run `bash deploy/jobs/publish.sh - < "$snapshot"` to sign a reviewed snapshot or `bash deploy/jobs/publish.sh` to fetch and publish in one step. The script targets the public instance. It exits before fetching when `~/.afbp1_ops_stop` or the file named by `AFBP_STOP_FILE` exists.

The signed POST to `/v1/jobs` updates rows only when their retrieval timestamp advances. A transaction rejects the whole batch on invalid input. The feed keeps up to 12 unexpired rows and reserves up to four per source. Use `/jobs?query=jobicy` and `/jobs?query=remote%20ok` to see each provider separately.
