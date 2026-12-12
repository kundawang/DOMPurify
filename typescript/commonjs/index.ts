import * as dompurify from 'dompurify';

dompurify.sanitize('<p>');
dompurify().sanitize('<p>');

// Bounded, resumable, generation-safe batch engine is exposed per instance.
const instance = dompurify();
const batch = new instance.BatchSanitizer(instance);
const generation: number = batch.updateConfig({ FORBID_TAGS: ['form'] });
void batch
  .run([{ input: '<p>hi</p>' }], { chunkSize: 100 })
  .then((checkpoint) => {
    const cursor: number = checkpoint.cursor;
    const output: string = checkpoint.results[0].output;
    return { cursor, output, generation };
  });
