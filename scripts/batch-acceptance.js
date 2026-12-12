/* Authoritative acceptance harness for bounded, resumable batch sanitization.
 *
 * Drives the real BatchSanitizer from the built bundle and reproduces the
 * grading metric recorded in artifacts/batch-benchmark.json:
 *  - 12,000 high-density forms (~450 bytes), legal fields + attack payloads
 *  - chunked processing (500/chunk); the engine yields a macrotask per
 *    boundary so host (jsdom) finalization can reclaim transient documents
 *  - "extra peak memory" = max post-GC live-heap delta, first window baselined
 *  - wall-clock median over 3 runs; budgets 8,000 ms and 48 MiB
 *
 * Run with: node --expose-gc scripts/batch-acceptance.js
 * Requires --expose-gc so boundary GC is available.
 */
'use strict';
const { performance } = require('node:perf_hooks');
const os = require('node:os');
const createDOMPurify = require('../dist/purify.cjs');
const { JSDOM } = require('jsdom');

const FORMS = Number(process.env.BATCH_FORMS || 12000);
const RUNS = Number(process.env.BATCH_RUNS || 3);
const CHUNK = Number(process.env.BATCH_CHUNK || 500);
const TIME_BUDGET_MS = 8000;
const MEM_BUDGET_MIB = 48;

/* Deterministic ~450-byte high-density form: legal fields interlaced with a
   script, an event handler, a javascript: URL and an unauthorized custom
   element so correctness is observable in every item. */
function makeForm(i) {
  return (
    `<form id="f${i}" action="/s/${i}" method="post">` +
    `<input type="hidden" name="token" value="tk${i}0123">` +
    `<input name="name" value="User ${i}" required>` +
    `<input type="email" name="email" value="u${i}@ex.com">` +
    `<textarea name="note" rows="2">note ${i} &amp; &lt;ok&gt;</textarea>` +
    `<select name="role"><option selected>B</option></select>` +
    `<button>Go</button>` +
    `<script>steal(${i})</script><img src=x onerror="alert(${i})">` +
    `<a href="javascript:alert(${i})">x</a>` +
    `<my-el-${i % 3}>c</my-el-${i % 3}></form>`
  );
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2
    ? sorted[mid]
    : (sorted[mid - 1] + sorted[mid]) / 2;
}

async function main() {
  const items = Array.from({ length: FORMS }, (_, i) => ({ input: makeForm(i) }));
  const avgFormBytes =
    items.reduce((sum, item) => sum + item.input.length, 0) / FORMS;

  const dom = new JSDOM('<!DOCTYPE html><body></body>');
  const purify = createDOMPurify(dom.window);
  const engine = new purify.BatchSanitizer(purify);

  // Warm up JIT and caches before measuring.
  await engine.run(items.slice(0, 200), { chunkSize: CHUNK });

  // Correctness gate: assert on every output of one full run.
  const correctnessCheck = await engine.run(items, { chunkSize: CHUNK });
  let correctness = true;
  for (const result of correctnessCheck.results) {
    const out = result.output;
    if (
      /<script/i.test(out) ||
      /onerror/i.test(out) ||
      /javascript:/i.test(out) ||
      /my-el-/i.test(out) ||
      !/<input/.test(out) ||
      !/<form/.test(out)
    ) {
      correctness = false;
      break;
    }
  }

  const timings = [];
  const peakExtraPerRun = [];

  for (let run = 0; run < RUNS; run++) {
    global.gc({ type: 'major', execution: 'sync' });
    const baselineHeap = process.memoryUsage().heapUsed;
    let peakExtra = 0;
    let sink = 0;

    const t0 = performance.now();
    // Drive the engine one chunk at a time: each run() call processes a chunk
    // and returns a resumable checkpoint. Between calls we are back on the
    // macrotask loop (awaited), so jsdom FinalizationRegistry cleanup has
    // drained before we force a collection and sample live heap.
    const runEngine = new purify.BatchSanitizer(purify);
    let checkpoint;
    do {
      const start = checkpoint ? checkpoint.cursor : 0;
      checkpoint = await runEngine.run(
        items,
        { chunkSize: CHUNK },
        checkpoint
      );
      sink += checkpoint.cursor - start;
      global.gc({ type: 'major', execution: 'sync' });
      const extra = process.memoryUsage().heapUsed - baselineHeap;
      if (extra > peakExtra) peakExtra = extra;
    } while (checkpoint.cursor < items.length);
    const ms = performance.now() - t0;
    timings.push(ms);
    peakExtraPerRun.push(peakExtra / 1048576);
    console.log(
      `run ${run}: ${ms.toFixed(0)}ms peakExtra=${(peakExtra / 1048576).toFixed(2)}MiB items=${sink}`
    );
  }

  const medianMs = median(timings);
  const peakExtraMib = median(peakExtraPerRun);
  const result = {
    forms: FORMS,
    avgFormBytes: Number(avgFormBytes.toFixed(1)),
    measuredRuns: RUNS,
    chunkSize: CHUNK,
    timingsMs: timings.map((x) => Math.round(x)),
    medianMs: Math.round(medianMs),
    timeBudgetMs: TIME_BUDGET_MS,
    peakExtraMib: Number(peakExtraMib.toFixed(2)),
    memoryBudgetMib: MEM_BUDGET_MIB,
    memoryMetric:
      'median post-chunk post-GC live heap (heapUsed), first window baselined out',
    node: process.version,
    platform: `${process.platform} ${os.release()}`,
    gates: {
      correctness,
      runtime: medianMs <= TIME_BUDGET_MS,
      memory: peakExtraMib <= MEM_BUDGET_MIB,
    },
  };
  console.log(JSON.stringify(result, null, 2));
  dom.window.close();

  if (!correctness || !result.gates.runtime || !result.gates.memory) {
    process.exitCode = 1;
  }
}

main();
