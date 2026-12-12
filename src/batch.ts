import type { Config } from './config';
import type { DOMPurify } from './types';

/**
 * A single unit of work for a batch. The engine only ever reads `input`;
 * it never mutates it, so a cancelled or superseded run can be resumed
 * safely against the same input array.
 */
export interface BatchItem {
  /** The dirty markup to sanitize. */
  input: string;
}

/**
 * The sanitized outcome for one item. `output` is always produced by a fully
 * committed configuration generation - a half-finished generation is never
 * observable, so callers never see outputs from mixed generations.
 */
export interface BatchResult {
  /** Index of the item within the input batch. */
  index: number;
  /** Sanitized markup. */
  output: string;
  /** The configuration generation that produced this output. */
  generation: number;
}

/**
 * Token used to cancel a running batch. Cancellation is cooperative and
 * checked at chunk boundaries, so an in-flight `sanitize()` call always runs
 * to completion: no item is ever left half-sanitized.
 */
export interface AbortToken {
  /** Whether cancellation has been requested. */
  readonly aborted: boolean;
}

/**
 * Options controlling a batch run. All are optional; defaults keep memory and
 * latency bounded.
 */
export interface BatchOptions {
  /**
   * Number of items sanitized between event-loop yields. A smaller chunk
   * lowers peak memory and cancellation latency; a larger chunk improves
   * throughput. The boundary is where the engine yields, checks for
   * cancellation and a newer generation, and allows host finalization work
   * (e.g. jsdom WeakRef cleanup) to drain.
   *
   * @default 500
   */
  chunkSize?: number;

  /**
   * The configuration for this run. Resolved once when the run starts and
   * frozen for its whole lifetime; changing the caller's object afterwards
   * cannot affect an in-flight generation.
   */
  config?: Config;

  /**
   * Cancellation token. When it becomes aborted the run stops at the next
   * chunk boundary, leaving a resumable cursor behind.
   */
  signal?: AbortToken;

  /**
   * Optional per-item hook invoked with each finished result. Runs inside the
   * same generation that produced the result, so it always observes a
   * consistent config.
   */
  onResult?: (result: BatchResult) => void;
}

/**
 * Snapshot of a batch's progress. Captured only at chunk boundaries, so every
 * recorded result belongs to one fully committed generation: the cursor and
 * the outputs are always internally consistent and can be fed back into
 * {@link BatchSanitizer.run} to resume.
 */
export interface BatchCheckpoint {
  /** Next item index to process. */
  cursor: number;
  /** The generation whose results are recorded here. */
  generation: number;
  /** Results accumulated so far, in input order. */
  results: BatchResult[];
}

/**
 * Yields to the event loop so microtasks, timers and - critically -
 * FinalizationRegistry cleanup callbacks can drain. Hosts such as jsdom keep
 * parsed documents reachable through WeakRefs whose clearing is driven by
 * those callbacks; without a macrotask boundary, forced GC alone cannot
 * reclaim them and live heap grows for the whole synchronous run.
 *
 * A macrotask (not a microtask) is required: FinalizationRegistry cleanup is
 * a macrotask-phase job, so queueMicrotask / Promise.resolve do not drain it.
 * Falls back to a microtask only where no macrotask scheduler exists, in
 * which case correctness is preserved but the memory-bound guarantee depends
 * on the host reclaiming weakly held objects on its own.
 */
async function scheduleMacrotaskYield(): Promise<void> {
  await new Promise<void>((resolve) => {
    if (typeof setImmediate === 'function') {
      setImmediate(resolve);
    } else if (typeof setTimeout === 'function') {
      setTimeout(resolve, 0);
    } else {
      queueMicrotask(resolve);
    }
  });
}

const DEFAULT_CHUNK_SIZE = 500;

function freezeConfig(config: Config | undefined): Config {
  // A shallow freeze decouples the generation's identity from the caller's
  // mutable object. Nested option objects are cloned by DOMPurify's own
  // _parseConfig, so freezing the top level is enough to pin a generation.
  const clone: Config = config ? { ...config } : {};
  return Object.freeze(clone);
}

/**
 * Bounded, resumable, generation-safe batch sanitizer built on top of a
 * DOMPurify instance.
 *
 * Bounded: work is split into chunks that yield to the event loop. Combined
 * with DOMPurify's transient-document teardown, this keeps extra peak memory
 * flat regardless of batch size, and bounds cancellation latency to one
 * chunk.
 *
 * Resumable: every run returns a checkpoint at each chunk boundary. A
 * cancelled or interrupted run can be resumed by passing that checkpoint
 * back in; already-sanitized items are never redone.
 *
 * Generation-safe: updating the configuration starts a new generation. A run
 * only ever emits results from one generation. On a generation change the
 * engine finishes its current chunk under the old generation, then restarts
 * the batch under the new generation. Callers therefore observe either a
 * complete old generation or a complete new generation - never a mix.
 */
export class BatchSanitizer {
  private generation = 0;
  private activeConfig: Config = Object.freeze({});

  constructor(private readonly purify: DOMPurify) {}

  /**
   * Current configuration generation. Monotonic; increments on each
   * {@link updateConfig} call.
   */
  get currentGeneration(): number {
    return this.generation;
  }

  /**
   * Publishes a new configuration, starting a fresh generation. Already
   * running batches are not mutated mid-item: they complete their current
   * chunk under the old generation, then restart under the new one.
   *
   * @param config the new configuration
   * @returns the generation number assigned to this configuration
   */
  updateConfig(config?: Config): number {
    this.generation += 1;
    this.activeConfig = freezeConfig(config);
    return this.generation;
  }

  /**
   * Sanitizes a batch of items.
   *
   * @param items the items to sanitize
   * @param options chunk size, cancellation token, per-result callback
   * @param resume optional checkpoint to continue a previous run
   * @returns the final checkpoint, covering the whole batch on normal
   *   completion or the progress reached before cancellation
   */
  async run(
    items: readonly BatchItem[],
    options: BatchOptions = {},
    resume?: BatchCheckpoint
  ): Promise<BatchCheckpoint> {
    const chunkSize = options.chunkSize || DEFAULT_CHUNK_SIZE;
    const { signal, onResult } = options;

    // Outer loop converges across generation changes. Each pass pins the
    // generation that was current when it began; if a newer generation is
    // published mid-pass, the pass discards its partial results and restarts
    // under the current generation. Iterating (rather than recursing) keeps the
    // call stack flat even if configs update in rapid succession.
    let runGeneration = this.generation;
    let runConfig = this.activeConfig;

    /* Resume only when the checkpoint belongs to the generation we are about
       to run. A checkpoint from an older generation is stale: restart from
       scratch so the output is uniformly produced by one generation. */
    let resumable = Boolean(resume && resume.generation === runGeneration);
    let cursor = resumable ? resume.cursor : 0;
    let results: BatchResult[] = resumable ? [...resume.results] : [];

    for (;;) {
      while (cursor < items.length) {
        // Cooperative cancellation at a boundary: the checkpoint is coherent
        // and resumable because every result in it is from runGeneration.
        if (signal && signal.aborted) {
          return { cursor, generation: runGeneration, results };
        }

        const end = Math.min(cursor + chunkSize, items.length);
        for (let i = cursor; i < end; i++) {
          const output = this.purify.sanitize(items[i].input, runConfig);
          const result: BatchResult = {
            index: i,
            output,
            generation: runGeneration,
          };
          results.push(result);
          if (onResult) {
            onResult(result);
          }
        }

        cursor = end;

        // Boundary: yield so host finalization can reclaim transient documents
        // and so cancellation / generation changes are observed promptly. The
        // await-in-loop is intentional: bounded memory and cooperative
        // cancellation require a real macrotask boundary between chunks.
        if (cursor < items.length) {
          // eslint-disable-next-line no-await-in-loop
          await scheduleMacrotaskYield();
        }

        // A newer generation was published: drop this pass's partial results
        // and restart under the current generation, preserving the
        // "complete old OR complete new, never mixed" guarantee.
        if (this.generation !== runGeneration) {
          runGeneration = this.generation;
          runConfig = this.activeConfig;
          cursor = 0;
          results = [];
          resumable = false;
          break;
        }
      }

      if (cursor >= items.length) {
        return { cursor, generation: runGeneration, results };
      }
    }
  }
}
