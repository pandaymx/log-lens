import { analyzeLogs } from '../core/analyzer.ts';
import type { AnalysisOptions, LogInput } from '../core/types.ts';
import { getPresetSample, type SamplePresetId } from '../samples/generator.ts';

type WorkerRequest =
  | { id: number; type: 'analyze'; inputs: LogInput[]; options: AnalysisOptions }
  | { id: number; type: 'preset'; presetId: SamplePresetId; options: AnalysisOptions };

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const msg = event.data;
  try {
    const inputs = msg.type === 'preset' ? getPresetSample(msg.presetId) : msg.inputs;
    const result = analyzeLogs(inputs, msg.options, (progress) => {
      self.postMessage({ id: msg.id, type: 'progress', progress });
    });
    if (msg.type === 'preset') {
      self.postMessage({
        id: msg.id,
        type: 'done',
        result,
        inputsMeta: inputs.map((x) => ({
          fileName: x.fileName,
          byteSize: x.content.length,
          sourceHint: x.sourceHint ?? 'auto',
        })),
      });
    } else {
      self.postMessage({ id: msg.id, type: 'done', result });
    }
  } catch (err) {
    self.postMessage({
      id: msg.id,
      type: 'error',
      error: err instanceof Error ? err.message : String(err),
    });
  }
};
