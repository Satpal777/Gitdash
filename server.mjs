import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';

const port = Number(process.env.PORT || 4177);
if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid PORT');

function fileToken() {
  let contents;
  try {
    contents = readFileSync(new URL('.env', import.meta.url), 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return '';
    throw new Error('Cannot read local .env file. Check file permissions.');
  }
  for (const line of contents.split(/\r?\n/)) {
    const match = line.match(/^\s*(?:export\s+)?GH_TOKEN\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s#]*))\s*(?:#.*)?$/);
    if (match) return (match[1] ?? match[2] ?? match[3]).trim();
  }
  return '';
}

const token = process.env.GH_TOKEN?.trim() || fileToken();

const messages = {
  NO_TOKEN: 'Set GH_TOKEN on this machine and restart the server to load your alerts.',
  BAD_TOKEN: 'GitHub rejected the token. Check its value and expiration, then restart the server.',
  ALERTS_FORBIDDEN: 'GitHub denied access to Dependabot alerts. Check repository access and token permissions.',
  RATE_LIMITED: 'GitHub’s rate limit was reached. Wait for it to reset, then refresh.',
  NETWORK_ERROR: 'Could not reach GitHub. Check your connection and refresh.',
  TIMEOUT: 'GitHub took too long to respond. Try refreshing in a moment.',
  GITHUB_ERROR: 'GitHub could not complete the scan. Try refreshing in a moment.',
};

class ScanError extends Error {
  constructor(code) {
    super(messages[code]);
    this.code = code;
  }
}

const alertsField = 'vulnerabilityAlerts';
const prsField = 'pullRequests';
const selections = {
  vulnerabilityAlerts: `first: 50, states: OPEN`,
  pullRequests: `first: 20, states: OPEN`,
};
const fields = {
  vulnerabilityAlerts: `
    number createdAt vulnerableManifestPath vulnerableRequirements
    securityVulnerability {
      severity package { name ecosystem } vulnerableVersionRange
      firstPatchedVersion { identifier }
      advisory { ghsaId summary permalink cvss { score } identifiers { type value } }
    }`,
  pullRequests: 'number title url createdAt author { login } headRefName',
};

function connection(field, more = false) {
  return `${field}(${selections[field]}${more ? ', after: $cursor' : ''}) {
    pageInfo { hasNextPage endCursor }
    nodes { ${fields[field]} }
  }`;
}

function repositoriesQuery(includePRs) {
  return `query Repositories($cursor: String) {
    viewer {
      login
      repositories(first: 50, affiliations: [OWNER], orderBy: { field: UPDATED_AT, direction: DESC }, after: $cursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
          name nameWithOwner owner { login } isPrivate isArchived isFork url
          ${connection(alertsField)}
          ${includePRs ? connection(prsField) : ''}
        }
      }
    }
  }`;
}

async function graphql(query, variables) {
  let response, payload;
  try {
    response = await fetch('https://api.github.com/graphql', {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: {
        Authorization: `Bearer ${token}`,
        'User-Agent': 'local-dependabot-dashboard',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ query, variables }),
    });
    payload = await response.json().catch(() => null);
  } catch (error) {
    throw new ScanError(error.name === 'TimeoutError' ? 'TIMEOUT' : 'NETWORK_ERROR');
  }

  // GitHub error strings may contain private data. Only return local messages.
  const errors = payload?.errors ?? [];
  const descriptions = errors.map(e => [e.type, e.extensions?.code, e.message].join(' '));
  const detail = [payload?.message, ...descriptions].join(' ');
  if (response.status === 401 || /bad credentials|UNAUTHENTICATED/i.test(detail)) throw new ScanError('BAD_TOKEN');
  if (response.status === 429 || /rate[_ -]?limit|abuse detection/i.test(detail) ||
      (response.status === 403 && (response.headers.get('x-ratelimit-remaining') === '0' || response.headers.has('retry-after')))) {
    throw new ScanError('RATE_LIMITED');
  }
  if (response.status === 403) throw new ScanError('ALERTS_FORBIDDEN');

  const data = payload?.data;
  for (const [i, error] of errors.entries()) {
    if (!/forbidden|not accessible|permission|access denied|not authorized|insufficient.scope/i.test(descriptions[i])) {
      throw new ScanError('GITHUB_ERROR');
    }
    const path = error.path ?? [];
    const field = path.includes(prsField) ? prsField : path.includes(alertsField) ? alertsField : null;
    const repo = path[0] === 'repository' ? data?.repository : data?.viewer?.repositories?.nodes?.[path[3]];
    if (repo && field) {
      repo[field] = null;
    } else if (field === prsField || /pull ?requests/i.test(descriptions[i])) {
      // A non-null PR field can invalidate the entire repository query.
      throw new ScanError('PRS_FORBIDDEN');
    } else if (!field || !data?.viewer?.repositories?.nodes?.some(r => r?.vulnerabilityAlerts)) {
      throw new ScanError('ALERTS_FORBIDDEN');
    }
  }
  if (!response.ok || !data) throw new ScanError('GITHUB_ERROR');
  return data;
}

function nextCursor(page, seen) {
  if (!page.pageInfo.hasNextPage) return null;
  const cursor = page.pageInfo.endCursor;
  if (!cursor || seen.has(cursor)) throw new ScanError('GITHUB_ERROR');
  seen.add(cursor);
  return cursor;
}

async function collect(repo, field) {
  const nodes = [];
  const seen = new Set();
  let page = repo[field];
  while (page) {
    nodes.push(...page.nodes);
    const cursor = nextCursor(page, seen);
    if (!cursor) return nodes;
    try {
      const data = await graphql(`query More($owner: String!, $name: String!, $cursor: String!) {
        repository(owner: $owner, name: $name) { ${connection(field, true)} }
      }`, { owner: repo.owner.login, name: repo.name, cursor });
      page = data.repository?.[field];
    } catch (error) {
      if (['ALERTS_FORBIDDEN', 'PRS_FORBIDDEN'].includes(error.code)) return null;
      throw error;
    }
  }
  return null;
}

function matchingPRs(name, prs) {
  if (!name) return [];
  const escape = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const exact = escape(name);
  const branchName = name.startsWith('@') ? escape(name.replace('/', '-')) : exact;
  const title = new RegExp(`(?:^|[^\\w@./-])${exact}(?![\\w/-]|\\.\\w)`, 'i');
  const branch = new RegExp(`(?:^|/)(?:${exact}|${branchName})(?:$|/|-v?\\d)`, 'i');
  return prs.filter(pr => title.test(pr.title) || branch.test(pr.headRefName))
    .map(({ number, title, url }) => ({ number, title, url }));
}

function normalizeAlert(repo, alert, prs) {
  const v = alert.securityVulnerability;
  const advisory = v.advisory;
  const identifiers = advisory.identifiers ?? [];
  const severity = v.severity.toUpperCase();
  return {
    repo: repo.nameWithOwner, repoUrl: repo.url, isPrivate: repo.isPrivate, isArchived: repo.isArchived,
    number: alert.number, createdAt: alert.createdAt, manifestPath: alert.vulnerableManifestPath,
    requirements: alert.vulnerableRequirements, severity: severity === 'MEDIUM' ? 'MODERATE' : severity,
    packageName: v.package.name, ecosystem: v.package.ecosystem, vulnerableRange: v.vulnerableVersionRange,
    patchedVersion: v.firstPatchedVersion?.identifier ?? null,
    ghsaId: advisory.ghsaId, summary: advisory.summary, advisoryUrl: advisory.permalink,
    cvssScore: advisory.cvss?.score ?? null, cveId: identifiers.find(id => id.type === 'CVE')?.value ?? null,
    identifiers, alertUrl: `https://github.com/${repo.nameWithOwner}/security/dependabot/${alert.number}`,
    fixPRs: matchingPRs(v.package.name, prs),
  };
}

async function confirmAlertAccess(repos) {
  const ordered = [...repos.filter(r => !r.isArchived), ...repos.filter(r => r.isArchived)];
  for (const repo of ordered.slice(0, 3)) {
    let status;
    try {
      const response = await fetch(`https://api.github.com/repos/${repo.nameWithOwner}/dependabot/alerts?per_page=1`, {
        redirect: 'error',
        signal: AbortSignal.timeout(15000),
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'User-Agent': 'local-dependabot-dashboard',
          'X-GitHub-Api-Version': '2022-11-28',
        },
      });
      status = response.status;
      await response.arrayBuffer().catch(() => null);
    } catch {
      return; // Network trouble: don't block a scan that otherwise succeeded.
    }
    if (status === 200) return;
    if (status === 401) throw new ScanError('BAD_TOKEN');
    if (status === 403) throw new ScanError('ALERTS_FORBIDDEN');
    // 404 = alerts disabled for this repo; try the next one.
  }
}

async function scan() {
  const repos = [], alerts = [], dependabotPRs = [], warnings = [];
  const seen = new Set();
  let viewer, cursor = null, includePRs = true, readable = 0;
  do {
    let data;
    try {
      data = await graphql(repositoriesQuery(includePRs), { cursor });
    } catch (error) {
      if (error.code !== 'PRS_FORBIDDEN' || !includePRs) throw error;
      includePRs = false;
      data = await graphql(repositoriesQuery(false), { cursor });
    }
    viewer = data.viewer.login;
    const page = data.viewer.repositories;
    for (const repo of page.nodes) {
      if (!repo) {
        warnings.push('GitHub omitted an inaccessible repository.');
        continue;
      }
      const { nameWithOwner, isPrivate, isArchived, isFork, url } = repo;
      repos.push({ nameWithOwner, isPrivate, isArchived, isFork, url });
      const open = await collect(repo, alertsField);
      const pulls = await collect(repo, prsField);
      if (!pulls) warnings.push(`Cannot read pull requests for ${nameWithOwner}.`);
      const bots = (pulls ?? []).filter(pr => /^dependabot(?:\[bot\])?$/i.test(pr.author?.login));
      for (const { number, title, url, createdAt } of bots) {
        dependabotPRs.push({ repo: nameWithOwner, number, title, url, createdAt });
      }
      if (!open) {
        warnings.push(`Cannot read Dependabot alerts for ${nameWithOwner}.`);
        continue;
      }
      readable++;
      for (const alert of open) alerts.push(normalizeAlert(repo, alert, bots));
    }
    cursor = nextCursor(page, seen);
  } while (cursor);
  if (!readable && (repos.length || warnings.length)) throw new ScanError('ALERTS_FORBIDDEN');
  // GitHub GraphQL silently returns an empty alert list (instead of an error) when the
  // token lacks "Dependabot alerts: Read-only". The REST endpoint does return 403 in that
  // case, so when GraphQL reports zero alerts, confirm access through REST.
  if (!alerts.length && repos.length) await confirmAlertAccess(repos);
  return { ok: true, viewer, fetchedAt: new Date().toISOString(), reposScanned: repos.length,
    repos, alerts, dependabotPRs, warnings };
}

let cache, inFlight;
async function getAlerts(refresh) {
  if (!token) throw new ScanError('NO_TOKEN');
  if (!inFlight && !refresh && cache && Date.now() - Date.parse(cache.fetchedAt) < 120000) {
    return { ...cache, cached: true };
  }
  inFlight ??= scan().finally(() => { inFlight = null; });
  cache = await inFlight;
  return { ...cache, cached: false };
}

const files = new Map();
for (const [file, type] of [['index.html', 'text/html'], ['styles.css', 'text/css'], ['app.js', 'text/javascript']]) {
  files.set('/' + file, { type, body: readFileSync(new URL('public/' + file, import.meta.url)) });
}
files.set('/', files.get('/index.html'));

const headers = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

const server = createServer(async (req, res) => {
  function send(status, body, type = 'text/plain') {
    res.writeHead(status, { ...headers, 'Content-Type': type + '; charset=utf-8' });
    res.end(req.method === 'HEAD' ? undefined : body);
  }
  const localPort = req.socket.localPort;
  if (req.headersDistinct.host?.length !== 1 ||
      ![`127.0.0.1:${localPort}`, `localhost:${localPort}`].includes(req.headers.host)) {
    return send(403, 'Forbidden');
  }
  if (!['GET', 'HEAD'].includes(req.method)) {
    res.setHeader('Allow', 'GET, HEAD');
    return send(405, 'Method not allowed');
  }
  const [path, search] = req.url.split('?', 2);
  const file = files.get(path);
  if (file) return send(200, file.body, file.type);
  const site = req.headers['sec-fetch-site'];
  if (path.startsWith('/api/') && site !== undefined && !['same-origin', 'none'].includes(site)) {
    return send(403, 'Forbidden');
  }
  if (path === '/api/health') {
    return send(200, JSON.stringify({ ok: true, tokenConfigured: Boolean(token) }), 'application/json');
  }
  if (path !== '/api/alerts') return send(404, 'Not found');
  try {
    const result = await getAlerts(new URLSearchParams(search).get('refresh') === '1');
    const body = JSON.stringify(result);
    if (body.includes(token)) throw new ScanError('GITHUB_ERROR');
    send(200, body, 'application/json');
  } catch (error) {
    const code = error instanceof ScanError && messages[error.code] ? error.code : 'GITHUB_ERROR';
    const status = { NO_TOKEN: 400, BAD_TOKEN: 401, ALERTS_FORBIDDEN: 403, RATE_LIMITED: 429 }[code] ?? 502;
    send(status, JSON.stringify({ ok: false, error: { code, message: messages[code] } }), 'application/json');
  }
});

server.listen(port, '127.0.0.1', () => {
  console.log(`http://127.0.0.1:${server.address().port} • Token configured: ${token ? 'yes' : 'no'}`);
});
