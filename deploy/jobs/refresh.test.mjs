import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {fetchJobs} from './refresh.mjs';

const now = Date.parse('2026-12-12T10:00:00Z') / 1000;
const j = {
  id: 123, jobTitle: 'Data Engineer', companyName: 'Example', jobGeo: 'Italy',
  url: 'https://jobicy.com/jobs/123-data-engineer', pubDate: '2026-12-11T00:00:00+00:00',
  jobDescription: 'Design data pipelines.', expiryDate: '2026-12-13T12:00:00Z',
};
const r = {
  id: '234', position: 'Software Engineer', company: 'Demo', location: 'Asia',
  url: 'https://remoteOK.com/remote-jobs/remote-software-engineer-234',
  date: '2026-12-11T10:00:00Z', description: 'Write integration tests.',
};

function feeds(jobicy, remoteok) {
  return (url, opts) => {
    assert.equal(opts.redirect, 'error');
    assert.equal(opts.credentials, 'omit');
    if (url === 'https://jobicy.com/api/jobs?count=100') return Response.json({jobs: jobicy});
    assert.equal(url, 'https://remoteok.com/api');
    return remoteok instanceof Response ? remoteok : Response.json([{legal: 'terms'}, ...remoteok]);
  };
}

test('keeps provider attribution, verbatim URLs, real deadlines and a seven-day maximum', async () => {
  const rows = await fetchJobs(feeds([j], [r]), now);
  assert.equal(rows.length, 2);
  const a = rows.find(x => x.id === 'jobicy-123');
  const b = rows.find(x => x.id === 'remoteok-234');
  assert.equal(a.provider, 'Jobicy');
  assert.equal(a.expires_at, Date.parse(j.expiryDate)/1000);
  assert.equal(b.provider, 'Remote OK');
  assert.equal(b.url, r.url);
  assert.equal(b.expires_at, b.posted_at + 7*86400);
  assert.equal(b.checked_at, now);
  assert.equal('description' in b, false);
  assert.equal('salary' in b, false);
});

test('skips incomplete, stale, invalid, closed, off-host and ineligible rows', async () => {
  for (const change of [
    {pubDate: '2026-12-05T10:00:00Z'}, {pubDate: '2026-12-13T10:00:00Z'},
    {pubDate: '2026-12-11'}, {expiryDate: '2027-02-30T12:00:00Z'},
    {expiryDate: '2026-12-12T10:00:00Z'}, {status: 'closed'}, {id: '1e3'},
    {url: 'https://jobicy.com.example.org/jobs/123-abc'}, {url: 'https://jobicy.com/jobs/1-wrong'},
    {jobGeo: null}, {jobDescription: ''}, {jobTitle: 'Data Engineer\u202e'}, {companyName: '<b>Example</b>'},
    {jobTitle: 'Security Engineer'}, {jobTitle: 'Trading Analyst'}, {jobTitle: 'Unpaid Developer'},
    {jobDescription: 'Pay a <strong>registration</strong> fee.'}, {jobDescription: 'Deposit required.'},
  ]) {
    const jobs = await fetchJobs(feeds([null, {...j,...change}], [r]), now);
    assert.deepEqual(jobs.map(x => x.id), ['remoteok-234'], JSON.stringify(change));
  }
});

test('source failures are isolated, total failure does not replace the snapshot', async () => {
  for (const failure of [new Response('', {status:429}), new Response('{'),
                         new Response('x'.repeat(2*1024*1024+1), {headers:{'Content-Type':'application/json'}})]) {
    const jobs = await fetchJobs(feeds([j], failure), now);
    assert.equal(jobs[0].url, j.url);
  }
  await assert.rejects(fetchJobs(feeds([], []), now), /No eligible/);
  await assert.rejects(fetchJobs(() => { throw Error('offline'); }, now), /No eligible/);
});

test('deduplicates identifiers and equivalent roles, preserves both sources and caps rows', async () => {
  const dupe = {...r, position: 'Data Engineer', company: 'EXAMPLE', location: 'Italy'};
  assert.equal((await fetchJobs(feeds([j, j], [dupe]), now)).length, 1);
  const many = Array.from({length:15}, (_,i) =>
    ({...j,id:i+1,companyName:'Example '+i,url:'https://jobicy.com/jobs/'+(i+1)+'-data'}));
  const jobs = await fetchJobs(feeds(many,[r]), now);
  assert.equal(jobs.length, 8);
  assert.equal(new Set(jobs.map(x => x.provider)).size, 2);
});

test('the CLI emits a single minimized JSON payload, keeping diagnostics on stderr', () => {
  const setup = `Date.now = () => ${now * 1000};
    globalThis.fetch = async url => Response.json(url.includes('jobicy') ?
      {jobs: [${JSON.stringify({...j, companyName:'Acme "QA"',salaryMax: 1000})}]} : []);`;
  const stdout = execFileSync(process.execPath, [
    '--import', 'data:text/javascript,' + encodeURIComponent(setup),
    fileURLToPath(new URL('./refresh.mjs', import.meta.url)),
  ], {encoding:'utf8',stdio:['ignore','pipe','pipe']});
  const body = JSON.parse(stdout);
  assert.deepEqual(Object.keys(body), ['jobs']);
  assert.equal(body.jobs.length, 1);
  assert.equal(body.jobs[0].company, 'Acme "QA"');
  assert.deepEqual(Object.keys(body.jobs[0]).sort(),
    ['checked_at','company','expires_at','id','location','posted_at','provider','title','url']);
});
