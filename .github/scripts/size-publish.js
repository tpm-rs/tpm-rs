'use strict';

const fs = require('node:fs');
const path = require('node:path');

const MAX_REPORT_BYTES = 65536;
const MAX_ROWS = 64;
const WARN_ABS_BYTES = 4096n;
const WARN_PERCENT = 5n;
const TOKEN_RE = /^[a-z0-9_-]{1,64}$/;
const BASE_SHA_RE = /^[0-9a-f]{7,40}$/;
const HEAD_SHA_RE = /^[0-9a-f]{40}$/;
const RUN_URL_RE = /^https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\/actions\/runs\/\d+$/;
const TOP_KEYS = ['schema_version', 'base_sha', 'rows'];
const ROW_KEYS = ['bin', 'profile', 'target', 'head_flash', 'head_ram', 'base_flash', 'base_ram'];

function assertExactKeys(obj, expected, label) {
  if (
    typeof obj !== 'object' ||
    obj === null ||
    Array.isArray(obj) ||
    Object.getPrototypeOf(obj) !== Object.prototype
  ) {
    throw new Error(`${label}: expected plain object`);
  }
  const keys = Object.keys(obj);
  if (keys.length !== expected.length || !expected.every((k) => Object.hasOwn(obj, k))) {
    throw new Error(`${label}: unexpected keys`);
  }
}

function assertNonNegSafeInt(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${label}: expected non-negative safe integer`);
  }
  return BigInt(value);
}

function isRegressionWarn(baseBytes, deltaBytes) {
  if (deltaBytes <= 0n) return false;
  if (deltaBytes > WARN_ABS_BYTES) return true;
  return baseBytes > 0n && deltaBytes * 100n > baseBytes * WARN_PERCENT;
}

function formatUint(val) {
  return val.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function formatSignedBytes(delta) {
  if (delta > 0n) return `+${formatUint(delta)} B`;
  if (delta < 0n) return `-${formatUint(-delta)} B`;
  return '0 B';
}

function formatDeltaWithPct(delta, base) {
  const bytes = formatSignedBytes(delta);
  if (base === 0n) {
    return delta === 0n ? '0 B (0.0%)' : bytes;
  }
  const signum = delta > 0n ? 1n : (delta < 0n ? -1n : 0n);
  const scaled = (delta * 1000n + (base / 2n) * signum) / base;
  const absTenths = scaled < 0n ? -scaled : scaled;
  const whole = absTenths / 10n;
  const frac = absTenths % 10n;
  const sign = delta > 0n ? '+' : (delta < 0n ? '-' : '');
  return `${bytes} (${sign}${whole}.${frac}%)`;
}

module.exports = async function publishSizeReport({ github, context, core }) {
  const run = context.payload.workflow_run;
  if (!run || typeof run.head_sha !== 'string' || !HEAD_SHA_RE.test(run.head_sha)) {
    throw new Error('Invalid workflow_run.head_sha');
  }
  if (typeof run.html_url !== 'string' || !RUN_URL_RE.test(run.html_url)) {
    throw new Error('Invalid workflow_run.html_url');
  }

  const reportDir = process.env.REPORT_DIR;
  if (!reportDir || !fs.lstatSync(reportDir).isDirectory()) {
    throw new Error('Artifact download directory missing');
  }
  const entries = fs.readdirSync(reportDir);
  if (entries.length !== 1 || entries[0] !== 'size-report.json') {
    throw new Error(`Unexpected artifact contents (${entries.length} entry/entries)`);
  }
  const reportPath = path.join(reportDir, 'size-report.json');
  const stat = fs.lstatSync(reportPath);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error('size-report.json must be a regular file');
  }
  if (stat.size > MAX_REPORT_BYTES) {
    throw new Error(`size-report.json exceeds ${MAX_REPORT_BYTES} bytes (${stat.size})`);
  }

  const data = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  assertExactKeys(data, TOP_KEYS, 'root');
  if (data.schema_version !== 1) {
    throw new Error(`Unsupported schema_version: ${String(data.schema_version)}`);
  }
  if (
    data.base_sha !== null &&
    (typeof data.base_sha !== 'string' || !BASE_SHA_RE.test(data.base_sha))
  ) {
    throw new Error('Invalid base_sha');
  }
  if (!Array.isArray(data.rows) || data.rows.length < 1 || data.rows.length > MAX_ROWS) {
    throw new Error(`rows must contain 1..=${MAX_ROWS} entries`);
  }

  let warnCount = 0;
  let measuredCount = 0;
  let maxFlashDelta = null;
  let maxRamDelta = null;
  const tableLines = [
    '| Binary | Profile | Target | Flash (`.text`+`.rodata`+`.data`) | Flash Δ | RAM (`.data`+`.bss`) | RAM Δ | Status |',
    '| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- |',
  ];

  for (let i = 0; i < data.rows.length; i += 1) {
    const row = data.rows[i];
    assertExactKeys(row, ROW_KEYS, `rows[${i}]`);
    for (const field of ['bin', 'profile', 'target']) {
      if (typeof row[field] !== 'string' || !TOKEN_RE.test(row[field])) {
        throw new Error(`rows[${i}].${field}: invalid token`);
      }
    }
    const headFlash = assertNonNegSafeInt(row.head_flash, `rows[${i}].head_flash`);
    const headRam = assertNonNegSafeInt(row.head_ram, `rows[${i}].head_ram`);
    const baseNull = row.base_flash === null && row.base_ram === null;
    const basePresent = row.base_flash !== null && row.base_ram !== null;
    if (!baseNull && !basePresent) {
      throw new Error(`rows[${i}]: base_flash and base_ram must both be null or integers`);
    }

    let flashDeltaCell;
    let ramDeltaCell;
    let statusCell;
    if (basePresent) {
      const baseFlash = assertNonNegSafeInt(row.base_flash, `rows[${i}].base_flash`);
      const baseRam = assertNonNegSafeInt(row.base_ram, `rows[${i}].base_ram`);
      const flashDelta = headFlash - baseFlash;
      const ramDelta = headRam - baseRam;
      measuredCount += 1;
      if (maxFlashDelta === null || flashDelta > maxFlashDelta) maxFlashDelta = flashDelta;
      if (maxRamDelta === null || ramDelta > maxRamDelta) maxRamDelta = ramDelta;
      flashDeltaCell = formatDeltaWithPct(flashDelta, baseFlash);
      ramDeltaCell = formatDeltaWithPct(ramDelta, baseRam);
      if (isRegressionWarn(baseFlash, flashDelta) || isRegressionWarn(baseRam, ramDelta)) {
        warnCount += 1;
        statusCell = '⚠️ >4 KiB / >5%';
      } else {
        statusCell = 'OK';
      }
    } else {
      flashDeltaCell = 'Base: N/A (new)';
      ramDeltaCell = 'Base: N/A (new)';
      statusCell = 'new';
    }

    tableLines.push(
      `| \`${row.bin}\` | \`${row.profile}\` | \`${row.target}\` | ${formatUint(headFlash)} B | ${flashDeltaCell} | ${formatUint(headRam)} B | ${ramDeltaCell} | ${statusCell} |`,
    );
  }

  let title;
  if (measuredCount === 0) {
    title = 'Base: N/A (all new)';
  } else if (warnCount > 0) {
    const noun = warnCount === 1 ? 'row' : 'rows';
    title = `⚠️ ${warnCount} ${noun} >4 KiB / >5% (max Flash ${formatSignedBytes(maxFlashDelta)}, max RAM ${formatSignedBytes(maxRamDelta)})`;
  } else {
    title = `No size warnings (max Flash ${formatSignedBytes(maxFlashDelta)}, max RAM ${formatSignedBytes(maxRamDelta)})`;
  }

  const headShort = run.head_sha.slice(0, 12);
  const baseLabel = data.base_sha ? data.base_sha.slice(0, 12) : 'unavailable';
  const summary = [
    '## Freestanding Binary Size Report',
    '',
    `Comparing **head** \`${headShort}\` against **base** \`${baseLabel}\` (\`opt-level = "z"\`, \`lto = true\`, \`codegen-units = 1\`, \`panic = "abort"\`).`,
    '',
    ...tableLines,
    '',
    `For per-symbol \`<details>\` diffs, see the [workflow summary](${run.html_url}).`,
  ].join('\n');

  try {
    await github.rest.checks.create({
      owner: context.repo.owner,
      repo: context.repo.repo,
      name: 'Binary Size Report',
      head_sha: run.head_sha,
      details_url: run.html_url,
      status: 'completed',
      conclusion: warnCount > 0 ? 'neutral' : 'success',
      output: { title, summary },
    });
  } catch (err) {
    if (err && err.status === 422) {
      const detail = err.message ? ` (${err.message})` : '';
      core.warning(`Skipped check run for ${run.head_sha}: HTTP 422${detail}`);
      return;
    }
    throw err;
  }
};
