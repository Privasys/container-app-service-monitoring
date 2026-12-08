// Copyright (c) Privasys. Licensed under the AGPL-3.0.
//
// The status page.
//
// It is an ordinary status page in every respect but one: each bar on
// the uptime chart is a folded interval that exists as a row in an
// append-only ledger, so clicking one fetches its inclusion proof and
// checks it here, in the reader's browser, against a key fetched once
// from the service. Nothing on this page has to be taken on trust
// because the service said so.

const $ = (sel) => document.querySelector(sel);

const slug = (() => {
  const parts = location.pathname.split('/').filter(Boolean);
  return parts[0] === 'status' && parts[1] ? parts[1] : '';
})();

// One app's page lives under its account, at /@<account>/<app>/, or at
// /apps/<app id or name>/, on the shared platform instance, and reads that
// app's data; anywhere else the page reads the instance's own.
// /@/<account>/ is the address the site links to (the runtime serves only
// whole path segments in the clear); /@<account>/ is the older form.
const joinAccount = (p) => (p[0] === '@' && p[1] ? ['@' + p[1], ...p.slice(2)] : p);
const pathParts = joinAccount(location.pathname.split('/').filter(Boolean));
const account = pathParts[0] && pathParts[0].startsWith('@') ? pathParts[0] : '';
const appId = (pathParts[0] === 'apps' || account) && pathParts[1] ? decodeURIComponent(pathParts[1]) : '';
const publicBase = appId ? `/api/v1/public/apps/${encodeURIComponent(appId)}` : '/api/v1/public';

// A phone has no room for 90 bars, so it draws the most recent 30.
const narrow = window.matchMedia('(max-width: 640px)');
const NARROW_DAYS = 30;

const api = (path) => fetch(path, { headers: { accept: 'application/json' } }).then((r) => {
  if (!r.ok) throw new Error(`${path} answered ${r.status}`);
  return r.json();
});

let publicKey = null;
let keyConfirmed = null;
let page = null;

async function load() {
  try {
    // The key's bytes may come from the monitor; whether they are the
    // monitor's key is confirmed against its attested certificate, or its
    // anchor, before any signature is checked with them.
    const wellKnown = await api('/.well-known/privasys-monitor.json');
    const candidate = wellKnown.signing_key ? wellKnown.signing_key.public_key : null;
    // Which app is checked is the control plane's answer for this page's
    // hostname, never the monitor's own.
    keyConfirmed = await window.MonitorVerify.confirmKey(candidate, location.hostname, wellKnown.latest_checkpoint, wellKnown.app_hostname);
    publicKey = keyConfirmed.ok ? candidate : null;
    // Under a custom domain no control plane can say which app serves the
    // page, so the key stays unconfirmed here. The same page at the app's
    // own hostname confirms it by that hostname: the reader is sent there.
    const at = wellKnown.app_hostname;
    if (!keyConfirmed.ok && !window.MonitorVerify.hostedApp(location.hostname) &&
        at && window.MonitorVerify.hostedApp(at)) {
      keyConfirmed.verifyAt = `https://${at}${location.pathname}${location.search}`;
    }
  } catch (err) {
    // The page still renders without it; the verification section will
    // say the key could not be confirmed rather than claiming a pass.
    keyConfirmed = { ok: false, why: err.message };
  }
  page = await api(slug ? `${publicBase}/status/${encodeURIComponent(slug)}` : `${publicBase}/status`);
  if (appId) {
    const atom = document.getElementById('feed-atom');
    const json = document.getElementById('feed-json');
    if (atom) atom.href = `${publicBase}/history.atom`;
    if (json) json.href = `/api/v2/apps/${encodeURIComponent(appId)}/summary.json`;
    // An app that takes support requests links to them from its status page.
    fetch(`${publicBase}/support`, { headers: { accept: 'application/json' } }).then((r) => {
      const link = document.getElementById('get-support');
      if (!r.ok || !link) return;
      const app = encodeURIComponent(appId);
      const where = account ? `@/${account.slice(1)}/${app}/` : `support/${app}/`;
      link.href = location.hostname.startsWith('status.')
        ? `https://support.${location.hostname.slice('status.'.length)}/${where}`
        : `/support/${app}/`;
      link.hidden = false;
    }).catch(() => {});
  }
  render();
}

function render() {
  document.title = `${page.service} status`;
  $('#service-name').textContent = page.service;
  $('#service-description').textContent = page.description || '';

  const banner = $('#banner');
  banner.className = `banner ${page.indicator}`;
  $('#headline').textContent = page.headline;
  $('#updated').textContent = `updated ${formatTime(page.updated_at)}`;

  renderIncidents();
  renderMaintenance();
  renderComponents();
  renderHistory();
  renderAttestation();
}

function renderIncidents() {
  const section = $('#incidents');
  const list = $('#incident-list');
  list.innerHTML = '';
  if (!page.incidents || page.incidents.length === 0) { section.hidden = true; return; }
  section.hidden = false;
  for (const inc of page.incidents) list.appendChild(incidentCard(inc));
}

function renderHistory() {
  const section = $('#history');
  const list = $('#history-list');
  list.innerHTML = '';
  if (!page.history || page.history.length === 0) { section.hidden = true; return; }
  section.hidden = false;
  for (const inc of page.history.slice(0, 10)) list.appendChild(incidentCard(inc));
}

function incidentCard(inc) {
  const el = document.createElement('article');
  el.className = 'incident';
  const opened = formatTime(inc.opened_at);
  const resolved = inc.resolved_at ? `, resolved ${formatTime(inc.resolved_at)}` : '';
  el.innerHTML = `
    <h3></h3>
    <p class="meta"></p>
  `;
  el.querySelector('h3').textContent = inc.title;
  el.querySelector('.meta').textContent =
    `${inc.impact} impact, ${inc.status}${resolved} (opened ${opened}${inc.auto ? ', detected automatically' : ''})`;
  for (const update of inc.updates || []) {
    const u = document.createElement('div');
    u.className = 'update';
    const status = document.createElement('div');
    status.className = 'status';
    status.textContent = `${update.status} — ${formatTime(update.created_at)}`;
    const body = document.createElement('div');
    body.textContent = update.body;
    u.append(status, body);
    el.appendChild(u);
  }
  return el;
}

function renderMaintenance() {
  const section = $('#maintenance');
  const list = $('#maintenance-list');
  list.innerHTML = '';
  if (!page.maintenance || page.maintenance.length === 0) { section.hidden = true; return; }
  section.hidden = false;
  for (const w of page.maintenance) {
    const el = document.createElement('article');
    el.className = 'window';
    const title = document.createElement('h3');
    title.textContent = w.title;
    const meta = document.createElement('p');
    meta.className = 'meta';
    meta.textContent = `${formatTime(w.starts_at)} to ${formatTime(w.ends_at)}`;
    const declared = document.createElement('p');
    // The notice a window carried is shown, not implied. A window
    // declared after the outage it covers reads as exactly that.
    const late = w.lead_time < 0;
    declared.className = `declared${late ? ' late' : ''}`;
    declared.textContent = late
      ? `Declared ${formatDuration(-w.lead_time)} after it began, so it is not excluded from availability.`
      : `Declared ${formatDuration(w.lead_time)} in advance` +
        (w.excluded ? ', and excluded from availability.' : ', which is not enough notice to exclude it.');
    el.append(title, meta, declared);
    if (w.description) {
      const body = document.createElement('p');
      body.textContent = w.description;
      el.appendChild(body);
    }
    list.appendChild(el);
  }
}

function renderComponents() {
  const host = $('#components');
  host.innerHTML = '';
  for (const c of page.components || []) {
    const el = document.createElement('article');
    el.className = 'component';

    const head = document.createElement('div');
    head.className = 'component-head';
    const name = document.createElement('span');
    name.className = 'component-name';
    name.textContent = c.name;
    const status = document.createElement('span');
    status.className = `component-status status-${c.status}`;
    status.textContent = c.status.replace(/_/g, ' ');
    head.append(name, status);
    el.appendChild(head);

    if (c.description) {
      const desc = document.createElement('p');
      desc.className = 'muted';
      desc.textContent = c.description;
      el.appendChild(desc);
    }

    const bars = document.createElement('div');
    bars.className = 'bars';
    const allDays = c.days || [];
    const days = narrow.matches ? allDays.slice(-NARROW_DAYS) : allDays;
    for (const day of days) {
      const bar = document.createElement('div');
      bar.className = `bar ${day.status}`;
      bar.title = day.uptime_ppm < 0
        ? `${day.date}: nothing was observed`
        : `${day.date}: ${formatPPM(day.uptime_ppm)}` +
          (day.downtime_seconds ? `, ${formatDuration(day.downtime_seconds)} down` : '');
      bar.addEventListener('click', () => verifyDay(c, day, el));
      bars.appendChild(bar);
    }
    el.appendChild(bars);

    const legend = document.createElement('div');
    legend.className = 'bar-legend';
    const first = document.createElement('span');
    first.textContent = `${days.length} days ago`;
    const uptime = document.createElement('span');
    uptime.className = 'uptime';
    uptime.textContent = days.length < allDays.length
      ? `${formatPPM(c.uptime_ppm)} over ${allDays.length} days`
      : `${formatPPM(c.uptime_ppm)} uptime`;
    const last = document.createElement('span');
    last.textContent = 'today';
    legend.append(first, uptime, last);
    el.appendChild(legend);

    host.appendChild(el);
  }
}

// verifyDay fetches the proof behind one bar and checks it here.
//
// A bar is drawn from folded readings. Hours are ledger rows; a minute is
// held by the commitment of its window (five minutes by default), which
// the monitor writes shortly after the window closes. Any committed figure
// can be returned with its proof, so a reader who does not believe the bar
// can ask for the arithmetic. A figure in the window still open is not
// committed yet, and the page says when it will be rather than offering a
// check that cannot succeed.
async function verifyDay(component, day, host) {
  let panel = host.querySelector('.verify');
  if (!panel) {
    panel = document.createElement('div');
    panel.className = 'verify';
    host.appendChild(panel);
  }
  panel.textContent = `Fetching the readings behind ${day.date}…`;

  try {
    const from = day.start;
    const to = day.start + 86400;
    // The day's stretches of rounds in the same state, from the trace:
    // exact to the five minutes at every age.
    const params = new URLSearchParams({ from, to, width: '3600' });
    if (slug) params.set('service', slug);
    const uptime = await api(`${publicBase}/uptime/${encodeURIComponent(page.slug)}?${params}`);
    const buckets = (uptime.buckets || []).filter((b) => b.component_id === component.id);
    if (buckets.length === 0) {
      panel.textContent = `No readings are held for ${day.date}. A day with no readings is drawn as unknown, ` +
        'not as a good day.';
      return;
    }
    // The bar's own arithmetic, recomputed from the rounds.
    const observed = buckets.filter((b) => b.up + b.degraded + b.down > 0);
    const down = observed.filter((b) => b.verdict === 'down');
    const rounds = (list) => list.reduce((n, b) => n + b.width / 300, 0);
    const recomputed = observed.length === 0 ? -1
      : Math.round(((rounds(observed) - rounds(down)) / rounds(observed)) * 1000000);
    const converted = buckets.some((b) => b.source);

    // Only a committed figure is offered for checking.
    const committedUntil = uptime.committed_until || 0;
    const committed = buckets.filter((b) => b.start + b.width <= committedUntil);
    if (committed.length === 0) {
      const at = checkableAt(buckets[0], uptime);
      panel.textContent = `${day.date}: ${rounds(observed)} rounds so far, all in the round still open, ` +
        `so they are not committed yet. They are checkable from ${formatClock(at)}.`;
      return;
    }

    const target = committed[0];
    const response = await fetch(`${publicBase}/evidence/bucket?monitor=${encodeURIComponent(target.monitor_id)}` +
      `&width=${target.width}&start=${target.start}`, { headers: { accept: 'application/json' } });
    if (response.status === 409) {
      const pending = await response.json();
      panel.textContent = `${day.date}: this figure is not committed yet. It is checkable from ` +
        `${formatClock(pending.committed_by)}.`;
      return;
    }
    if (!response.ok) throw new Error(`the evidence answered ${response.status}`);
    const bundle = await response.json();
    const checks = await window.MonitorVerify.verifyBundle(bundle, publicKey, target);

    panel.innerHTML = '';
    const intro = document.createElement('p');
    intro.textContent = `${day.date}: ${rounds(observed)} rounds with a reading, ${rounds(down)} of them down, ` +
      `which is ${formatPPM(recomputed)} for the day. One stretch of them was fetched with its proof:`;
    panel.appendChild(intro);
    if (converted) {
      const note = document.createElement('p');
      note.className = 'converted';
      note.textContent = 'Part of this day was converted from an earlier version of the monitor: those figures are ' +
        "the monitor's computation from that version's data, not readings this version committed, and its " +
        'availability is approximate: where the earlier version kept only the counts of an hour, its down ' +
        'rounds are counted in proportion to its down readings, rounded up, and placed at its start.';
      panel.appendChild(note);
    }
    if (keyConfirmed && !keyConfirmed.ok) {
      const note = document.createElement('p');
      note.textContent = keyConfirmed.why;
      if (keyConfirmed.verifyAt) {
        note.append('. Signatures are checked on the monitor\'s own address: ');
        const link = document.createElement('a');
        link.href = keyConfirmed.verifyAt;
        link.textContent = keyConfirmed.verifyAt;
        note.appendChild(link);
      }
      panel.appendChild(note);
    }
    for (const check of checks) {
      const row = document.createElement('div');
      row.className = `check ${check.state}`;
      const mark = document.createElement('span');
      mark.className = 'mark';
      mark.textContent = check.state === 'pass' ? '✓' : check.state === 'fail' ? '✗' : '?';
      const text = document.createElement('span');
      text.textContent = `${check.name}: ${check.why}`;
      row.append(mark, text);
      panel.appendChild(row);
    }
  } catch (err) {
    panel.textContent = `The proof could not be checked: ${err.message}`;
  }
}

// checkableAt is when a figure's window is due to be committed: the end of
// its window, then the commit lag.
function checkableAt(bucket, uptime) {
  const width = uptime.window_seconds || 300;
  const lag = uptime.commit_lag_seconds || 60;
  return (Math.floor(bucket.start / width) + 1) * width + lag;
}

function formatClock(unix) {
  return new Date(unix * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function renderAttestation() {
  const dl = $('#attestation');
  dl.innerHTML = '';
  const att = page.attestation || {};
  const rows = [
    ['Instance', att.instance],
    ['Vantage point', att.vantage],
    ['Workload measurement', att.image_digest || 'not running under the platform'],
    ['Ledger root', att.root],
    ['Ledger version', String(att.version)],
    ['Signing key', att.key_id],
    ['Signing key confirmed', keyConfirmed ? `${keyConfirmed.ok ? 'yes' : 'no'}: ${keyConfirmed.why}` +
      (keyConfirmed.verifyAt ? `. Signatures are checked on the monitor's own address: ${keyConfirmed.verifyAt}` : '') : 'not checked'],
    // Rollback protection rests on the anchor at the control plane. Until
    // it holds this monitor's checkpoints the page says so, plainly.
    ['Rollback protection', keyConfirmed && keyConfirmed.rollbackFailed
      ? `FAILED: ${keyConfirmed.why}`
      : keyConfirmed && keyConfirmed.rollback
        ? 'active: the control plane anchors the checkpoints of this monitor under this key'
        : 'not active (no anchor service)'],
  ];
  for (const c of page.converted || []) {
    rows.push(['Converted history', `${formatDate(c.from)} to ${formatDate(c.to)}: the monitor's computation from ` +
      `${c.source} data, not readings this version committed. Its availability is approximate: an hour kept only ` +
      `as counts has its down rounds counted in proportion, rounded up. The old record ends at version ${c.final_version}, ` +
      `root ${c.final_root.slice(0, 16)}…`]);
  }
  for (const [label, value] of rows) {
    if (!value) continue;
    const dt = document.createElement('dt');
    dt.textContent = label;
    const dd = document.createElement('dd');
    dd.textContent = value;
    dl.append(dt, dd);
  }
}

function formatDate(unix) {
  return new Date(unix * 1000).toISOString().slice(0, 10);
}

function formatPPM(ppm) {
  if (ppm === undefined || ppm === null || ppm < 0) return 'no data';
  return `${(ppm / 10000).toFixed(3)}%`;
}

function formatDuration(seconds) {
  seconds = Math.round(seconds);
  if (seconds >= 86400) return `${Math.round(seconds / 86400)} days`;
  if (seconds >= 3600) return `${Math.round(seconds / 3600)} hours`;
  if (seconds >= 60) return `${Math.round(seconds / 60)} minutes`;
  return `${seconds} seconds`;
}

function formatTime(unix) {
  if (!unix) return '';
  return new Date(unix * 1000).toLocaleString();
}

load().catch((err) => {
  $('#headline').textContent = 'The status page could not be loaded';
  $('#updated').textContent = err.message;
});

narrow.addEventListener('change', () => { if (page) renderComponents(); });
