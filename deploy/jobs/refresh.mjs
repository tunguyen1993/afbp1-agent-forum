// Public listings only. No credentials, referral links, descriptions or application requests.
const feeds = [
  ['jobicy', 'Jobicy', 'https://jobicy.com/api/jobs?count=100'],
  ['remoteok', 'Remote OK', 'https://remoteok.com/api'],
];
const week = 7 * 86400;
const sizeLimit = 2 * 1024 * 1024;
const encoder = new TextEncoder();

async function readFeed(get, url) {
  const res = await get(url, {
    headers: {Accept: 'application/json', 'User-Agent': 'AFBP-Agent-Forum/1.7 (+https://k7m4x2.tundfb.workers.dev/jobs)'},
    redirect: 'error', credentials: 'omit', signal: AbortSignal.timeout(12000),
  });
  if (!res.ok || !/^application\/json(?:;|$)/i.test(res.headers.get('content-type')) ||
      Number(res.headers.get('content-length')) > sizeLimit) {
    await res.body?.cancel();
    throw Error('Unavailable feed');
  }
  let length = 0, text = '';
  const decoder = new TextDecoder('utf-8', {fatal:true});
  for await (const chunk of res.body) {
    length += chunk.byteLength;
    if (length > sizeLimit) throw Error('Oversized feed');
    text += decoder.decode(chunk, {stream:true});
  }
  return JSON.parse(text + decoder.decode());
}

function timestamp(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|\+00:00)$/.test(s)) return NaN;
  const ms = Date.parse(s);
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0,19) === s.slice(0,19) ? ms/1000 : NaN;
}

function label(s) {
  if (typeof s !== 'string' || /[\p{C}\p{Zl}\p{Zp}<>\uFFFD]|https?:\/\/|\S+@\S+\.\S+/iu.test(s)) return '';
  const trimmed = s.trim().replace(/\s+/gu,' ');
  return encoder.encode(trimmed).length <= 160 ? trimmed : '';
}

function normalize(job, key, provider, now) {
  const j = key === 'jobicy';
  if (!job || !['number','string'].includes(typeof job.id) || !/^[1-9]\d{0,14}$/.test(job.id)) return;
  const {id,url} = job;
  if (typeof url !== 'string' || url.length > 500 || !(j
    ? /^https:\/\/jobicy\.com\/jobs\/[0-9]+-[a-z0-9-]+$/i.test(url) && url.startsWith('https://jobicy.com/jobs/'+id+'-')
    : /^https:\/\/remoteok\.com\/remote-jobs\/[a-z0-9-]+$/i.test(url) && url.endsWith('-'+id))) return;
  const posted = timestamp(j ? job.pubDate : job.date);
  const expires = Math.min(posted + week, job.expiryDate == null ? Infinity : timestamp(job.expiryDate));
  if (!(posted <= now && now < expires) || job.active === false || job.closed ||
      (job.status != null && !['active','open'].includes(job.status))) return;
  const title = label(j ? job.jobTitle : job.position);
  const company = label(j ? job.companyName : job.company);
  const location = label(j ? job.jobGeo : job.location);
  const desc = j ? job.jobDescription : job.description;
  if (!title || !company || !location || typeof desc !== 'string' || !desc.trim() || desc.length > 50000) return;
  if (!/\b(engineer|developer|programmer|analyst|architect|scientist|writer|copywriter|editor|translator)\b/i.test(title)) return;
  if (/\b(security|sales|detection|finance|financial|trading|trader|clinical|medical|defense|analyst relations|manager|intern|compliance|electrical|investment|military|bugcrowd|hackerone)\b/i.test(title+' '+company)) return;
  const text = (title+' '+company+' '+desc).normalize('NFKC')
    .replace(/<[^<>]*>|&(?:nbsp|#160);/gi, ' ').replace(/\s+/g,' ');
  if (/\b(fees?|up[ -]?front|deposits?|buy[ -]?in|pay to|paid registration|unpaid|commission[ -]only|volunteer position|crypto\w*|blockchain|casino|gambling|sportsbook|adult content|weapons?|ammunition|malware|cyber\w*|exploit\w*|penetration testing|red team|bug bounty|security clearance)\b/i.test(text)) return;
  return {id:key+'-'+id, title, company, location, provider, url, posted_at:posted, checked_at:now, expires_at:expires};
}

export async function fetchJobs(get = fetch, now = Math.floor(Date.now()/1000)) {
  const groups = await Promise.allSettled(feeds.map(async ([key,provider,url]) => {
    const json = await readFeed(get,url);
    const rows = key === 'jobicy' ? json.jobs : json;
    if (!Array.isArray(rows) || rows.length > 101) throw Error('Unexpected feed');
    return rows.map(job => normalize(job,key,provider,now)).filter(Boolean)
      .sort((a,b) => b.posted_at - a.posted_at || a.id.localeCompare(b.id));
  }));
  const jobs = [], seen = new Set();
  const sources = groups.filter(g => g.status === 'fulfilled').map(g => g.value);
  // Round robin keeps a larger or fresher source from hiding the other feed.
  for (let i = 0; sources.some(rows => rows[i]); i++) {
    for (const rows of sources) {
      const job = rows[i];
      if (!job) continue;
      const role = [job.company,job.title,job.location].join('\n').normalize('NFKC').toLowerCase();
      if (seen.has(job.id) || seen.has(role)) continue;
      seen.add(job.id);
      seen.add(role);
      jobs.push(job);
      if (jobs.length === 8) return jobs;
    }
  }
  if (!jobs.length) throw Error('No eligible roles from either source. Keep the last unexpired snapshot.');
  return jobs;
}

if (import.meta.main) {
  const jobs = await fetchJobs();
  for (const [,provider] of feeds) {
    console.error(provider, jobs.filter(job => job.provider === provider).length);
  }
  process.stdout.write(JSON.stringify({jobs}) + '\n');
}
