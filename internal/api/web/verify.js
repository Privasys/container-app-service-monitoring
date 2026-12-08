// Copyright (c) Privasys. Licensed under the AGPL-3.0.
//
// Client-side verification of an evidence bundle.
//
// This file exists so that "verified" means something the reader's own
// browser worked out. It recomputes the ledger root from the proof and
// checks the monitor's signature; neither step asks the monitor to be
// believed. The one thing it cannot do offline is bind a ledger key to
// its leaf position, because that mapping is under the commitment key,
// which stays inside the enclave; the monitor's signature over the
// bundle is what asserts it, and the assertion is attributable.

const LEAF_TAG = 'enclave-os-merkle:leaf:v1';
const NODE_TAG = 'enclave-os-merkle:node:v1';
const PLACEHOLDER_TAG = 'ENCLAVE_OS_MERKLE_PLACEHOLDER';

function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) throw new Error('not hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function concat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

const encoder = new TextEncoder();

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

const leafHash = (path, vh) => sha256(concat(encoder.encode(LEAF_TAG), path, vh));
const nodeHash = (left, right) => sha256(concat(encoder.encode(NODE_TAG), left, right));
const placeholder = () => sha256(encoder.encode(PLACEHOLDER_TAG));

// decodeProof reads the wire format:
//   flags(1) [path(32) vh(32)] count(2, little endian) siblings(count * 32)
function decodeProof(hex) {
  const data = hexToBytes(hex);
  if (data.length === 0) throw new Error('empty proof');
  let off = 1;
  let leaf = null;
  if (data[0] === 1) {
    if (data.length < 65) throw new Error('truncated proof leaf');
    leaf = { path: data.slice(1, 33), vh: data.slice(33, 65) };
    off = 65;
  } else if (data[0] !== 0) {
    throw new Error('unknown proof flags');
  }
  if (data.length < off + 2) throw new Error('truncated proof');
  const count = data[off] | (data[off + 1] << 8);
  off += 2;
  if (data.length !== off + count * 32) throw new Error('proof length mismatch');
  const siblings = [];
  for (let i = 0; i < count; i++) siblings.push(data.slice(off + i * 32, off + (i + 1) * 32));
  return { leaf, siblings };
}

const bitAt = (path, i) => (path[Math.floor(i / 8)] & (0x80 >> (i % 8))) !== 0;

function commonPrefixBits(a, b) {
  for (let i = 0; i < 32; i++) {
    let x = a[i] ^ b[i];
    if (x !== 0) {
      let n = 0;
      while ((x & 0x80) === 0) { x = (x << 1) & 0xff; n++; }
      return i * 8 + n;
    }
  }
  return 256;
}

const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

// verifyProof recomputes the root and reports what the proof
// establishes about the position: present (with its value commitment)
// or absent.
async function verifyProof(rootHex, pathHex, proofHex) {
  const root = hexToBytes(rootHex);
  const path = hexToBytes(pathHex);
  const proof = decodeProof(proofHex);
  const n = proof.siblings.length;

  let acc;
  let present = false;
  if (proof.leaf) {
    if (equal(proof.leaf.path, path)) {
      present = true;
    } else if (commonPrefixBits(proof.leaf.path, path) < n) {
      throw new Error('the divergent leaf does not cover the proven position');
    }
    acc = await leafHash(proof.leaf.path, proof.leaf.vh);
  } else {
    acc = await placeholder();
  }

  for (let i = 0; i < n; i++) {
    const depth = n - 1 - i;
    const sib = proof.siblings[i];
    acc = bitAt(path, depth) ? await nodeHash(sib, acc) : await nodeHash(acc, sib);
  }

  if (!equal(acc, root)) {
    throw new Error(`the proof folds to ${bytesToHex(acc)}, not to the claimed root`);
  }
  return { present, vh: proof.leaf ? bytesToHex(proof.leaf.vh) : null };
}

// canonical renders a value the way the monitor hashes it: object
// members sorted by key, no insignificant whitespace, minimal escaping.
function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  }
  throw new Error('cannot canonicalise ' + typeof value);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// verifySignature checks an Ed25519 signature over the canonical form
// of a document. Browsers without Ed25519 in WebCrypto report the check
// as unavailable rather than as passing.
async function verifySignature(publicKeyB64, signatureB64, document) {
  if (!publicKeyB64) return { ok: false, unavailable: true, why: 'no verification key fetched' };
  let key;
  try {
    key = await crypto.subtle.importKey('raw', base64ToBytes(publicKeyB64), { name: 'Ed25519' }, false, ['verify']);
  } catch (err) {
    return { ok: false, unavailable: true, why: 'this browser cannot verify Ed25519 signatures' };
  }
  const ok = await crypto.subtle.verify(
    { name: 'Ed25519' }, key,
    base64ToBytes(signatureB64),
    encoder.encode(canonical(document)),
  );
  return { ok, unavailable: false, why: ok ? '' : 'the signature does not match the bundle' };
}

// The fields of a folded interval, as the monitor encodes one.
const intervalFields = ['monitor_id', 'component_id', 'service_id', 'start', 'width', 'up', 'degraded',
  'down', 'errors', 'in_maintenance', 'latency_p50', 'latency_p95', 'latency_max', 'verdict'];

function sameInterval(a, b) {
  return intervalFields.every((k) => a[k] === b[k]);
}

function intervalOfRow(row) {
  return {
    monitor_id: row.monitor_id, component_id: row.component_id, service_id: row.service_id,
    start: row.bucket_start, width: row.width_seconds, up: row.up_count, degraded: row.degraded_count,
    down: row.down_count, errors: row.error_count, in_maintenance: row.maint_count,
    latency_p50: row.latency_p50, latency_p95: row.latency_p95, latency_max: row.latency_max,
    verdict: row.verdict,
  };
}

const textDecoder = new TextDecoder();

function jsonOfBlob(b64) {
  return JSON.parse(textDecoder.decode(base64ToBytes(b64 || '')) || 'null');
}

// verifyInterval is the check monitor-verify calls "interval". Since
// v0.1.41 a minute is not a row of its own: the bundle proves the row that
// holds it (its window's commitment, or a report that cites it) and names
// the minute in its bucket field. The minute has to be in that row with
// every figure equal. A bundle whose row is the interval names none, and
// the row itself is the interval. Either way, the interval proven has to
// be the figure the page drew.
async function verifyInterval(bundle, figure) {
  const row = bundle.row;
  if (!bundle.present || !row) {
    return { ok: false, why: 'the row that should hold the interval is not present' };
  }
  let claimed = bundle.bucket || null;
  let held = [];
  if (bundle.table === 'app_hours') {
    const trace = traceHolds(row, claimed);
    if (!trace.ok) return trace;
    if (figure && !sameInterval(claimed, figure)) {
      return { ok: false, why: 'the interval proven is not the figure the page drew' };
    }
    return { ok: true, why: `the check's trace for the ${row.width_seconds}s period beginning ${row.period_start} ` +
      `says every round from ${claimed.start} to ${claimed.start + claimed.width} was ${claimed.verdict}` +
      (figure ? ', and it is the figure the page drew' : '') };
  }
  if (bundle.table === 'buckets') {
    held = [intervalOfRow(row)];
    claimed = claimed || held[0];
  } else if (bundle.table === 'reading_windows') {
    if (!claimed || claimed.width !== 60 || row.monitor_id !== claimed.monitor_id ||
        claimed.start < row.window_start || claimed.start >= row.window_start + row.width_seconds) {
      return { ok: false, why: 'the window commitment is for another check or another window' };
    }
    held = (jsonOfBlob(row.minutes) || []).map((m) => ({
      monitor_id: row.monitor_id, component_id: row.component_id, service_id: row.service_id,
      start: m[0], width: 60, up: m[1], degraded: m[2], down: m[3], errors: m[4], in_maintenance: m[5],
      latency_p50: m[6], latency_p95: m[7], latency_max: m[8], verdict: m[9],
    }));
  } else if (bundle.table === 'reports') {
    held = jsonOfBlob(row.evidence) || [];
    const sum = await sha256(concat(encoder.encode('privasys-monitor/report-evidence/v1'),
      encoder.encode(canonical(held))));
    if (bytesToHex(sum) !== row.evidence_hash) {
      return { ok: false, why: "the report's evidence does not hash to what the report committed to" };
    }
  } else {
    return { ok: false, why: `a ${bundle.table} row does not hold folded intervals` };
  }
  if (!claimed) return { ok: false, why: 'the bundle names no interval' };
  // Since v0.2.0 a report holds stretches of rounds; an interval inside one
  // is held by it.
  if (bundle.table === 'reports' && isStretch(claimed) &&
      held.some((h) => isStretch(h) && h.monitor_id === claimed.monitor_id && h.verdict === claimed.verdict &&
        h.start <= claimed.start && claimed.start + claimed.width <= h.start + h.width)) {
    if (figure && !sameInterval(claimed, figure)) {
      return { ok: false, why: 'the interval proven is not the figure the page drew' };
    }
    return { ok: true, why: `the report's evidence holds the rounds from ${claimed.start} to ${claimed.start + claimed.width}` };
  }
  const found = held.find((h) => h.monitor_id === claimed.monitor_id && h.width === claimed.width &&
    h.start === claimed.start);
  if (!found) return { ok: false, why: `the row does not hold the ${claimed.width}s interval beginning ${claimed.start}` };
  if (!sameInterval(found, claimed)) {
    return { ok: false, why: `the row holds the ${claimed.width}s interval beginning ${claimed.start} with different figures` };
  }
  if (figure && !sameInterval(claimed, figure)) {
    return { ok: false, why: 'the interval proven is not the figure the page drew' };
  }
  return { ok: true, why: `the ${bundle.table} row holds the ${claimed.width}s interval beginning ${claimed.start}` +
    (figure ? ', and it is the figure the page drew' : '') };
}

// ROUND is the five-minute round, one bit of a check's trace.
const ROUND = 300;

function isStretch(b) {
  if (!b || b.width <= 0 || b.width % ROUND !== 0 || b.start % ROUND !== 0) return false;
  const rounds = b.width / ROUND;
  return (b.verdict === 'down' && b.down === rounds && b.up === 0) ||
    (b.verdict === 'up' && b.up === rounds && b.down === 0);
}

function traceBit(bytes, i) {
  return i >= 0 && (i >> 3) < bytes.length && (bytes[i >> 3] & (1 << (i & 7))) !== 0;
}

// traceHolds checks an interval against a check's row of app_hours, as
// monitor-verify does: the row is the check's, and every round of the
// interval is done and up, or done and down, by the row's own bits.
function traceHolds(row, claimed) {
  if (!claimed) return { ok: false, why: 'the bundle names no interval' };
  if (row.check_id !== claimed.monitor_id) return { ok: false, why: "the row is another check's trace" };
  if ((row.source || '') !== (claimed.source || '')) {
    return { ok: false, why: 'the interval does not say where the row came from' };
  }
  if (!isStretch(claimed)) return { ok: false, why: "the interval's counts are not its rounds" };
  const done = base64ToBytes(row.done_bits || '');
  const ok = base64ToBytes(row.ok_bits || '');
  const up = claimed.verdict !== 'down';
  if (claimed.start < row.period_start || claimed.start + claimed.width > row.period_start + row.width_seconds) {
    return { ok: false, why: 'the interval is outside the row' };
  }
  for (let t = claimed.start; t < claimed.start + claimed.width; t += ROUND) {
    const i = (t - row.period_start) / ROUND;
    if (!traceBit(done, i) || traceBit(ok, i) !== up) {
      return { ok: false, why: `the row's bits do not say the round at ${t} was ${claimed.verdict}` };
    }
  }
  return { ok: true };
}

// The control plane that hosts an app's hostname, by the page's own host.
// An app is served at <name>.<app domain>; nothing the monitor serves picks
// the control plane, or the app.
function hostedApp(host) {
  // A fixed list: an app is served at <name>.<one of these>, and nothing
  // else is taken for an app hostname.
  const domains = [
    ['.apps.privasys.org', 'https://api.developer.privasys.org'],
    ['.apps.test.privasys.org', 'https://api.developer.test.privasys.org'],
    // The test platform's earlier app domain, which still resolves.
    ['.apps-test.privasys.org', 'https://api.developer.test.privasys.org'],
  ];
  const h = (host || '').toLowerCase();
  for (const [suffix, plane] of domains) {
    if (!h.endsWith(suffix)) continue;
    const name = h.slice(0, -suffix.length);
    if (/^[a-z0-9][a-z0-9-]*$/.test(name)) return { name, plane };
  }
  return null;
}

const SIGNING_KEY_OID = '1.3.6.1.4.1.65230.5.4.1';
const APP_ID_OID = '1.3.6.1.4.1.65230.4.1';
const IMAGE_DIGEST_OID = '1.3.6.1.4.1.65230.4.2';

async function getJSON(url) {
  const r = await fetch(url, { headers: { accept: 'application/json' } });
  if (!r.ok) throw new Error(`${new URL(url).host} answered ${r.status}`);
  return r.json();
}

function extOf(att, oid) {
  const ext = (att.app_extensions || []).find((e) => e.oid === oid);
  return ext ? (ext.value_hex || '').toLowerCase() : null;
}

// confirmKey checks that a signing key is the key of the app that serves
// this page. The page asks the control plane of its own host which app
// serves the hostname (its resolve, which must name this very hostname),
// then reads that app's certificate as the control plane attested it, and
// requires it to carry that app's id and its current build, which the
// runtime sets and an app cannot, and the key's SHA-256. The key's bytes may
// come from the monitor: they are used only once all of that holds. An
// anchor that names another key is a failure. The answer also says whether
// rollback protection is active: it is only when the anchor holds this key.
async function confirmKey(publicKeyB64, host, latest, planeHost) {
  const h = (host || location.hostname).toLowerCase();
  let page = hostedApp(h);
  // Under an adopter's own hostname, the control plane asked is the one that
  // hosts the monitor's app hostname (planeHost, taken from the fixed list
  // only), and it answers which app serves this hostname from the alias the
  // adopter proved. That app is then attested like any other.
  let alias = false;
  if (!page && planeHost) {
    const p = hostedApp(planeHost);
    if (p) {
      page = { name: null, plane: p.plane };
      alias = true;
    }
  }
  if (!publicKeyB64) return { ok: false, why: 'no signing key was fetched', rollback: false };
  if (!page) {
    return { ok: false, rollback: false,
      why: 'this page is not served at an app hostname a control plane hosts, so its signing key cannot be confirmed' };
  }
  const fingerprint = bytesToHex(await sha256(base64ToBytes(publicKeyB64)));
  let app;
  try {
    app = await getJSON(alias
      ? `${page.plane}/api/v1/apps/by-hostname/${encodeURIComponent(h)}/resolve`
      : `${page.plane}/api/v1/apps/by-name/${encodeURIComponent(page.name)}/resolve`);
  } catch (err) {
    return { ok: false, rollback: false, why: `the control plane could not say which app serves this page: ${err.message}` };
  }
  if ((!alias && (app.hostname || '').toLowerCase() !== h) || !app.app_id || !app.image_digest) {
    return { ok: false, rollback: false, why: 'the control plane does not name an attested app at this hostname' };
  }
  const appHex = app.app_id.replace(/-/g, '').toLowerCase();
  let att;
  try {
    att = await getJSON(`${page.plane}/api/v1/apps/${encodeURIComponent(app.app_id)}/attest`);
  } catch (err) {
    return { ok: false, rollback: false, why: `the app's attestation could not be read: ${err.message}` };
  }
  if (extOf(att, APP_ID_OID) !== appHex) {
    return { ok: false, rollback: false, why: `the attested certificate is not app ${app.app_id}'s` };
  }
  if (extOf(att, IMAGE_DIGEST_OID) !== app.image_digest.toLowerCase()) {
    return { ok: false, rollback: false, why: 'the attested certificate is not of the build the control plane names for the app' };
  }
  if (extOf(att, SIGNING_KEY_OID) !== fingerprint) {
    return { ok: false, rollback: false, why: 'the attested certificate names another signing key' };
  }
  let rollback = false;
  let history = null;
  try {
    const r = await fetch(`${page.plane}/api/v1/monitor/${encodeURIComponent(app.app_id)}/anchor`, { headers: { accept: 'application/json' } });
    if (r.ok) {
      const anchor = (await r.json()).anchor;
      if (anchor && anchor.key_sha256 !== fingerprint) {
        return { ok: false, rollback: false, why: 'the anchor holds another signing key than the attested certificate names' };
      }
      rollback = !!anchor;
      // The reader's side of the anchor: the monitor's latest checkpoint
      // must not be behind the anchor's, nor another at the same version.
      history = compareWithAnchor(latest, anchor);
    }
  } catch (err) { /* no anchor service: rollback protection is not active, and the page says so */ }
  if (history && !history.ok) {
    return { ok: false, rollback: true, rollbackFailed: true, why: history.why };
  }
  return { ok: true, rollback, appId: app.app_id,
    why: `the key is the one in the attested certificate of app ${app.display_name || app.name} (${app.name}, ${app.app_id}), build ${app.image_digest.slice(0, 12)}…, as ${new URL(page.plane).host} read it` };
}

// compareWithAnchor is what monitor-verify's chain check does with
// --anchor: an anchor ahead of the monitor, or holding another checkpoint at
// the same version, means the monitor serves an older or a different
// history. An anchor behind it is publishing lag.
function compareWithAnchor(latest, anchor) {
  if (!anchor) return { ok: true };
  const a = anchor.checkpoint && anchor.checkpoint.checkpoint;
  const m = latest && latest.checkpoint;
  if (!a) return { ok: false, why: 'the anchor holds no checkpoint it can read' };
  if (!m) return { ok: false, why: `the monitor serves no checkpoint, and the anchor holds version ${a.version}` };
  if (a.version > m.version) {
    return { ok: false, why: `the monitor's latest checkpoint is version ${m.version}, and the anchor holds version ${a.version}: the monitor is serving an older history` };
  }
  if (a.version === m.version && a.root !== m.root) {
    return { ok: false, why: `at version ${a.version} the anchor holds another root than the monitor: the monitor is serving a different history` };
  }
  return { ok: true };
}

// verifyBundle runs the whole chain and returns one result per check,
// so a partial failure says which part failed.
async function verifyBundle(bundle, publicKeyB64, figure) {
  const checks = [];

  try {
    const result = await verifyProof(bundle.root, bundle.path, bundle.proof);
    if (result.present !== bundle.present) {
      checks.push({ name: 'Merkle proof', state: 'fail',
        why: `the bundle says the entry is ${bundle.present ? 'present' : 'absent'}, the proof says otherwise` });
    } else {
      checks.push({ name: 'Merkle proof', state: 'pass',
        why: `folds to the claimed root and shows the entry ${result.present ? 'present' : 'absent'}` });
    }
  } catch (err) {
    checks.push({ name: 'Merkle proof', state: 'fail', why: err.message });
  }

  // The monitor signs the bundle with its signature field emptied, not
  // removed: the field is always present in the encoding, so blanking it
  // is what reproduces the bytes that were signed.
  const unsigned = Object.assign({}, bundle, { signature: '' });
  const sig = await verifySignature(publicKeyB64, bundle.signature, unsigned);
  checks.push({
    name: 'Monitor signature',
    state: sig.unavailable ? 'unknown' : (sig.ok ? 'pass' : 'fail'),
    why: sig.ok ? `signed by key ${bundle.key_id.slice(0, 16)}…` : sig.why,
  });

  try {
    const interval = await verifyInterval(bundle, figure);
    checks.push({ name: 'Interval', state: interval.ok ? 'pass' : 'fail', why: interval.why });
  } catch (err) {
    checks.push({ name: 'Interval', state: 'fail', why: err.message });
  }

  const anchor = bundle.checkpoint;
  if (!anchor) {
    checks.push({ name: 'Checkpoint anchor', state: 'unknown',
      why: 'the bundle carries no checkpoint; ask the monitor to issue one' });
  } else if (anchor.checkpoint.root === bundle.root && anchor.checkpoint.version === bundle.version) {
    const cpSig = await verifySignature(publicKeyB64, anchor.signature, anchor.checkpoint);
    checks.push({
      name: 'Checkpoint anchor',
      state: cpSig.unavailable ? 'unknown' : (cpSig.ok ? 'pass' : 'fail'),
      why: cpSig.ok
        ? `state ${bundle.version} is the state checkpoint ${anchor.checkpoint.version} attests`
        : cpSig.why,
    });
  } else {
    checks.push({ name: 'Checkpoint anchor', state: 'unknown',
      why: `read at version ${bundle.version}, latest checkpoint covers ${anchor.checkpoint.version}; ` +
           'compare against a checkpoint you hold for this version' });
  }

  return checks;
}

window.MonitorVerify = { verifyBundle, verifyInterval, verifyProof, canonical, bytesToHex, confirmKey, traceHolds, hostedApp, compareWithAnchor };
