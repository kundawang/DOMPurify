/*
 * QUnit suite for the bounded, resumable, generation-safe BatchSanitizer.
 *
 * Loaded by the jsdom node runner. Exercises the four acceptance concerns that
 * are observable without GC instrumentation: sanitization correctness,
 * cooperative cancellation + resumability, configuration-generation
 * atomicity, and per-result delivery. Memory/time gates are measured by
 * scripts/batch-acceptance.js, which needs --expose-gc.
 */
(function (global, factory) {
  typeof exports === 'object' && typeof module !== 'undefined'
    ? (module.exports = factory())
    : typeof define === 'function' && define.amd
      ? define(factory)
      : ((global =
          typeof globalThis !== 'undefined' ? globalThis : global || self),
        (global.batchTestSuite = factory()));
})(this, function () {
  return function batchTestSuite(DOMPurify) {
    const BatchSanitizer = DOMPurify.BatchSanitizer;

    const dangerous = (i) =>
      `<form id="f${i}" action="/s/${i}" method="post">` +
      `<input name="name" value="User ${i}" required>` +
      `<textarea name="note">note ${i}</textarea>` +
      `<script>steal(${i})</script><img src=x onerror="alert(${i})">` +
      `<a href="javascript:alert(${i})">x</a>` +
      `<my-el-${i % 3}>c</my-el-${i % 3}></form>`;

    const makeItems = (n) =>
      Array.from({ length: n }, (_, i) => ({ input: dangerous(i) }));

    QUnit.module('BatchSanitizer — export & shape', () => {
      QUnit.test('is exposed on every DOMPurify instance', (assert) => {
        assert.strictEqual(typeof BatchSanitizer, 'function');
        const instance = DOMPurify;
        assert.ok(new instance.BatchSanitizer(instance) instanceof BatchSanitizer);
      });
    });

    QUnit.module('BatchSanitizer — correctness', () => {
      QUnit.test('keeps legal fields, strips scripts/handlers/custom elements', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const checkpoint = await engine.run(makeItems(40), { chunkSize: 8 });
        assert.strictEqual(checkpoint.results.length, 40);
        for (const result of checkpoint.results) {
          assert.ok(!/<script/i.test(result.output), 'no <script>');
          assert.ok(!/onerror/i.test(result.output), 'no event handler');
          assert.ok(!/javascript:/i.test(result.output), 'no javascript: URL');
          assert.ok(!/my-el-/i.test(result.output), 'no unauthorized custom element');
          assert.ok(/<input/.test(result.output), 'legal <input> retained');
          assert.ok(/<form/.test(result.output), 'legal <form> retained');
          assert.strictEqual(result.generation, 0);
        }
      });

      QUnit.test('output matches a plain DOMPurify.sanitize() call', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const items = makeItems(25);
        const checkpoint = await engine.run(items, { chunkSize: 7 });
        for (const result of checkpoint.results) {
          assert.strictEqual(
            result.output,
            DOMPurify.sanitize(items[result.index].input)
          );
        }
      });
    });

    QUnit.module('BatchSanitizer — cancellation & resumability', () => {
      QUnit.test('cancels on a chunk boundary with a coherent checkpoint', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const signal = { aborted: false };
        const pending = engine.run(makeItems(500), { chunkSize: 100, signal });
        signal.aborted = true;
        const checkpoint = await pending;

        assert.ok(checkpoint.cursor < 500, 'stopped before the end');
        assert.ok(checkpoint.cursor % 100 === 0, 'stopped on a chunk boundary');
        assert.strictEqual(
          checkpoint.results.length,
          checkpoint.cursor,
          'result count matches cursor'
        );
        assert.ok(
          checkpoint.results.every((r) => r.generation === checkpoint.generation),
          'checkpoint holds one generation only'
        );
      });

      QUnit.test('resumes from a checkpoint without redoing or gaps', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const items = makeItems(300);
        const signal = { aborted: false };
        const pending = engine.run(items, { chunkSize: 100, signal });
        signal.aborted = true;
        const partial = await pending;

        const done = await engine.run(items, { chunkSize: 100 }, partial);
        assert.strictEqual(done.cursor, items.length, 'reaches the end');
        assert.strictEqual(done.results.length, items.length, 'one result per item');
        assert.deepEqual(
          done.results.map((r) => r.index),
          items.map((_, i) => i),
          'indices are contiguous and ordered'
        );
      });
    });

    QUnit.module('BatchSanitizer — configuration generations', () => {
      QUnit.test('mid-run config update yields one uniform new generation', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const items = makeItems(400);
        const pending = engine.run(items, { chunkSize: 100 });
        const newGeneration = engine.updateConfig({ FORBID_TAGS: ['form'] });
        assert.strictEqual(newGeneration, 1);

        const checkpoint = await pending;
        assert.strictEqual(checkpoint.generation, 1, 'committed under new generation');
        assert.strictEqual(checkpoint.cursor, items.length, 'whole batch completed');
        assert.ok(
          checkpoint.results.every((r) => r.generation === 1),
          'no mixed generations'
        );
        assert.ok(
          checkpoint.results.every((r) => !/<form/.test(r.output)),
          'new config applied uniformly'
        );
      });

      QUnit.test('a stale-generation checkpoint is restarted, not merged', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const stale = {
          cursor: 10,
          generation: 0,
          results: [{ index: 0, output: 'STALE', generation: 0 }],
        };
        engine.updateConfig({}); // advance to generation 1
        const checkpoint = await engine.run(makeItems(20), { chunkSize: 5 }, stale);
        assert.strictEqual(checkpoint.generation, 1);
        assert.strictEqual(checkpoint.cursor, 20);
        assert.ok(
          !checkpoint.results.some((r) => r.output === 'STALE'),
          'stale output discarded'
        );
      });

      QUnit.test('currentGeneration is monotonic across updates', (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        assert.strictEqual(engine.currentGeneration, 0);
        assert.strictEqual(engine.updateConfig({}), 1);
        assert.strictEqual(engine.updateConfig({ KEEP_CONTENT: false }), 2);
        assert.strictEqual(engine.currentGeneration, 2);
      });
    });

    QUnit.module('BatchSanitizer — result delivery', () => {
      QUnit.test('onResult fires once per item in input order', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const seen = [];
        await engine.run(makeItems(30), {
          chunkSize: 7,
          onResult: (result) => seen.push(result.index),
        });
        assert.deepEqual(
          seen,
          Array.from({ length: 30 }, (_, i) => i)
        );
      });
    });

    QUnit.module('BatchSanitizer — edge cases', () => {
      QUnit.test('empty batch resolves to a zero checkpoint', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const checkpoint = await engine.run([], { chunkSize: 10 });
        assert.strictEqual(checkpoint.cursor, 0);
        assert.deepEqual(checkpoint.results, []);
      });

      QUnit.test('a chunk larger than the batch runs in one chunk', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const checkpoint = await engine.run([{ input: '<p>x</p>' }], {
          chunkSize: 1000,
        });
        assert.strictEqual(checkpoint.cursor, 1);
        assert.strictEqual(checkpoint.results[0].output, '<p>x</p>');
      });

      QUnit.test('abort before start yields a resumable zero checkpoint', async (assert) => {
        const engine = new BatchSanitizer(DOMPurify);
        const items = Array.from({ length: 100 }, (_, i) => ({
          input: `<p>${i}</p>`,
        }));
        const aborted = await engine.run(items, {
          chunkSize: 25,
          signal: { aborted: true },
        });
        assert.strictEqual(aborted.cursor, 0);
        assert.deepEqual(aborted.results, []);
        const done = await engine.run(items, { chunkSize: 25 }, aborted);
        assert.strictEqual(done.cursor, 100);
        assert.strictEqual(done.results.length, 100);
      });
    });
  };
});
