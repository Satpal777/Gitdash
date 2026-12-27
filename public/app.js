const byId = id => document.getElementById(id);
const severityOrder = ['CRITICAL', 'HIGH', 'MODERATE', 'LOW'];
const severityButtons = document.querySelectorAll('#severities button');
const dateFormat = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
let alerts = [];
let visible = [];

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function link(text, url) {
  if (typeof url !== 'string' || !(url.startsWith('https://github.com/') || url.startsWith('https://nvd.nist.gov/'))) {
    return element('span', text);
  }
  const node = element('a', text);
  node.href = url;
  node.target = '_blank';
  node.rel = 'noopener noreferrer';
  return node;
}

function prLink(pr) {
  const node = link('#' + pr.number, pr.url);
  node.title = pr.title;
  return node;
}

function alertRow(a) {
  const row = element('tr');
  function cell(...items) {
    const td = element('td');
    td.append(...items);
    row.append(td);
    return td;
  }

  const repo = cell(link(a.repo, a.repoUrl), element('small', a.isPrivate ? 'Private' : 'Public'));
  if (a.isArchived) repo.append(element('small', 'Archived'));

  const severity = a.severity.toLowerCase();
  const pill = element('span', a.severity[0] + severity.slice(1), 'pill ' + severity);
  pill.prepend(element('i'));
  const score = cell(pill);
  if (a.cvssScore != null) score.append(element('div', 'CVSS ' + a.cvssScore, 'secondary'));

  cell(element('code', a.packageName, 'package'), element('small', a.ecosystem),
    element('div', a.manifestPath, 'secondary path'));
  const advisory = cell();
  if (a.cveId) advisory.append(link(a.cveId, 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(a.cveId)), ' ');
  advisory.append(link(a.ghsaId, a.advisoryUrl), element('div', a.summary, 'summary'));
  cell(element('code', a.vulnerableRange ?? '—'),
    element('div', a.patchedVersion ? 'Fix: ' + a.patchedVersion : 'No patch', 'secondary patch'));
  const prs = cell();
  if (!a.fixPRs.length) prs.textContent = '—';
  for (const pr of a.fixPRs) prs.append(prLink(pr), ' ');

  const date = new Date(a.createdAt);
  const days = Math.max(0, Math.floor((Date.now() - date) / 86400000));
  cell(dateFormat.format(date), element('div', days ? days + (days === 1 ? ' day ago' : ' days ago') : 'Today', 'secondary'));
  const direct = link('#' + a.number + ' ↗', a.alertUrl);
  direct.title = 'View alert on GitHub';
  cell(direct);
  return row;
}

const newest = (a, b) => b.createdAt.localeCompare(a.createdAt);
const sorts = {
  Severity: (a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity) || newest(a, b),
  Newest: newest,
  'Repo A-Z': (a, b) => a.repo.localeCompare(b.repo),
  'CVSS Score': (a, b) => (b.cvssScore ?? -1) - (a.cvssScore ?? -1),
};

function render() {
  const query = byId('search').value.trim().toLowerCase();
  const selected = [...severityButtons].filter(b => b.getAttribute('aria-pressed') === 'true')
    .map(b => b.textContent.toUpperCase());
  const repo = byId('repository').value;
  const visibility = byId('visibility').value;
  const ecosystem = byId('ecosystem').value;
  visible = alerts.filter(a =>
    (!selected.length || selected.includes(a.severity)) &&
    (!repo || repo === a.repo) &&
    (!visibility || (visibility === 'Private') === a.isPrivate) &&
    (!ecosystem || ecosystem === a.ecosystem) &&
    (!byId('patched').checked || a.patchedVersion) &&
    (!byId('unarchived').checked || !a.isArchived) &&
    (!query || [a.repo, a.packageName, a.cveId, a.ghsaId, a.summary, ...a.identifiers.map(id => id.value)]
      .some(value => value?.toLowerCase().includes(query)))
  ).sort(sorts[byId('sort').value]);

  byId('showing').textContent = `Showing ${visible.length} of ${alerts.length} alerts`;
  byId('empty').hidden = visible.length > 0;
  byId('empty').textContent = alerts.length ? 'No alerts match the filters' : 'No open Dependabot alerts';
  byId('csv').disabled = byId('json').disabled = !visible.length;
  const body = byId('rows');
  body.replaceChildren();
  for (const alert of visible) body.append(alertRow(alert));
  body.closest('.scroll').scrollTop = 0;
}

function options(id, values) {
  const select = byId(id);
  const previous = select.value;
  select.replaceChildren(select.options[0]);
  for (const value of [...new Set(values)].sort((a, b) => a.localeCompare(b))) {
    select.append(element('option', value));
  }
  if (values.includes(previous)) select.value = previous;
}

function populate(data) {
  alerts = data.alerts;
  byId('viewer').textContent = data.viewer;
  byId('scanned').textContent = data.reposScanned + (data.reposScanned === 1 ? ' repo scanned' : ' repos scanned');
  byId('updated').textContent = 'Updated ' + new Date(data.fetchedAt).toLocaleString();
  byId('total').textContent = alerts.length;
  for (const severity of severityOrder) {
    byId(severity).textContent = alerts.filter(a => a.severity === severity).length;
  }
  byId('affected').textContent = new Set(alerts.map(a => a.repo)).size;
  byId('pr-count').textContent = data.dependabotPRs.length;
  byId('pr-total').textContent = '(' + data.dependabotPRs.length + ')';
  byId('prs').hidden = !data.dependabotPRs.length;
  byId('pr-list').replaceChildren();
  for (const pr of data.dependabotPRs) {
    const item = element('li');
    item.append(pr.repo, ' ', prLink(pr), ' ', pr.title);
    byId('pr-list').append(item);
  }
  byId('warnings').hidden = !data.warnings.length;
  byId('warning-count').textContent = 'Incomplete scan · ' + data.warnings.length + ' access warnings';
  byId('warning-list').replaceChildren(...data.warnings.map(text => element('li', text)));
  options('repository', data.repos.map(repo => repo.nameWithOwner));
  options('ecosystem', alerts.map(a => a.ecosystem));
  byId('dashboard').hidden = false;
  render();
}

function showError({ code, message }) {
  const titles = {
    NO_TOKEN: 'Connect your GitHub account',
    BAD_TOKEN: 'Check your GitHub token',
    ALERTS_FORBIDDEN: 'Allow access to Dependabot alerts',
  };
  byId('error-title').textContent = titles[code] ?? 'Unable to load alerts';
  byId('message').textContent = message;
  byId('setup').hidden = !titles[code];
  byId('error').hidden = false;
}

async function load(refresh = false) {
  byId('refresh').disabled = true;
  byId('loading').hidden = false;
  byId('error').hidden = true;
  try {
    const response = await fetch(refresh ? '/api/alerts?refresh=1' : '/api/alerts');
    const data = await response.json();
    if (data.ok) populate(data);
    else showError(data.error);
  } catch {
    showError({ message: 'Check that the local server is running, then refresh.' });
  } finally {
    byId('refresh').disabled = false;
    byId('loading').hidden = true;
  }
}

function csvCell(value) {
  let text = String(value ?? '');
  if (/^\s*[=+@-]|^[\t\r\n]/.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}

function csv() {
  const columns = Object.keys(visible[0]);
  const lines = [columns.join(',')];
  for (const a of visible) {
    const row = { ...a, identifiers: a.identifiers.map(id => id.value).join(' '),
      fixPRs: a.fixPRs.map(pr => pr.url).join(' ') };
    lines.push(columns.map(key => csvCell(row[key])).join(','));
  }
  return lines.join('\r\n');
}

function download(format) {
  const json = format === 'json';
  const blob = new Blob([json ? JSON.stringify(visible, null, 2) : csv()],
    { type: json ? 'application/json' : 'text/csv;charset=utf-8' });
  const a = element('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'dependabot-alerts.' + format;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

byId('filters').addEventListener('submit', event => event.preventDefault());
byId('filters').addEventListener('input', render);
byId('sort').addEventListener('change', render);
for (const button of severityButtons) {
  button.addEventListener('click', () => {
    button.setAttribute('aria-pressed', button.getAttribute('aria-pressed') !== 'true');
    render();
  });
}
byId('clear').addEventListener('click', () => {
  byId('filters').reset();
  for (const button of severityButtons) button.setAttribute('aria-pressed', 'false');
  render();
});
byId('refresh').addEventListener('click', () => load(true));
byId('csv').addEventListener('click', () => download('csv'));
byId('json').addEventListener('click', () => download('json'));
load();
