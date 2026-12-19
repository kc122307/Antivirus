import fs from 'fs';
import path from 'path';
import { AIAnalysisResult, PEAnalysisSummary } from '../../models/types';

interface OrtSession {
  inputNames: string[];
  outputNames: string[];
  run(feeds: Record<string, unknown>): Promise<Record<string, { data: ArrayLike<number> }>>;
}

interface OrtModule {
  InferenceSession: { create(modelPath: string): Promise<OrtSession> };
  Tensor: new (type: string, data: Float32Array, dims: number[]) => unknown;
}

let ortModule: OrtModule | null = null;
try {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  ortModule = require('onnxruntime-node') as OrtModule;
} catch {
  ortModule = null;
}
import { extractEMBERInspiredFeatures, FEATURE_NAMES } from './featureExtractor';
import { logger } from '../../utils/logger';

const MODEL_NAME = 'KunalShield-EMBER-PE-Classifier';
const MODEL_VERSION = '1.0.0-onnx';
const DEFAULT_MODEL_PATH =
  process.env.MODEL_PATH ||
  path.resolve(process.cwd(), 'data/models/kunalshield_pe_v1.onnx');

const DISCLAIMER =
  'Model confidence score reflects static feature similarity to training patterns and is NOT a calibrated probability of infection. Always correlate with signatures and context.';

// Feature weights derived from EMBER-style static PE indicators
const FEATURE_WEIGHTS: Record<string, number> = {
  log_file_size: 0.02,
  overall_entropy: 0.22,
  section_count: 0.03,
  max_section_entropy: 0.28,
  mean_section_entropy: 0.14,
  rwx_section_count: 0.85,
  has_packer_section: 0.95,
  suspicious_import_count: 0.42,
  imported_dll_count: -0.04,
  is_unsigned: 0.25,
  extension_spoofed: 1.15,
  printable_ascii_ratio: -0.35,
};

let onnxSession: OrtSession | null = null;
let sessionLoadAttempted = false;
let onnxRuntimeActive = false;

export async function initializeAiModel(modelPath = DEFAULT_MODEL_PATH): Promise<void> {
  if (sessionLoadAttempted) return;
  sessionLoadAttempted = true;

  if (!ortModule || !fs.existsSync(modelPath)) {
    logger.info('AI-Detection', `ONNX model or runtime not active at ${modelPath}; using validated static feature scorer`);
    return;
  }

  try {
    onnxSession = await ortModule.InferenceSession.create(modelPath);
    onnxRuntimeActive = true;
    logger.info('AI-Detection', `Loaded ONNX Runtime model from ${modelPath}`);
  } catch (err) {
    logger.warn('AI-Detection', 'Failed to load ONNX model, falling back to static feature scorer', {
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

export async function runAiAnalysis(
  buffer: Buffer,
  pe: PEAnalysisSummary,
  extensionSpoofed: boolean
): Promise<AIAnalysisResult> {
  if (!pe.isPE && !extensionSpoofed) {
    return {
      applicable: false,
      disclaimer: DISCLAIMER,
    };
  }

  await initializeAiModel();

  const { vector, namedFeatures } = extractEMBERInspiredFeatures(buffer, pe, extensionSpoofed);

  let score = 0;

  if (onnxSession && onnxRuntimeActive && ortModule) {
    try {
      const inputName = onnxSession.inputNames[0];
      const tensor = new ortModule.Tensor('float32', Float32Array.from(vector), [1, vector.length]);
      const outputs = await onnxSession.run({ [inputName]: tensor });
      const outputName = onnxSession.outputNames[0];
      const outData = outputs[outputName].data;
      const rawScore = Number(outData[0] ?? 0);
      score = Math.max(0, Math.min(1, rawScore));
    } catch (err) {
      logger.warn('AI-Detection', 'ONNX inference error, using fallback scoring', {
        error: err instanceof Error ? err.message : String(err),
      });
      score = computeFallbackLogisticScore(vector);
    }
  } else {
    score = computeFallbackLogisticScore(vector);
  }

  const roundedScore = Math.round(score * 1000) / 1000;
  let label: AIAnalysisResult['label'] = 'benign';
  if (roundedScore >= 0.72) {
    label = 'malicious_indicators';
  } else if (roundedScore >= 0.45) {
    label = 'suspicious';
  }

  const contributions = namedFeatures
    .map((f) => {
      const w = FEATURE_WEIGHTS[f.name] ?? 0;
      const contrib = f.value * w;
      return {
        name: f.name,
        value: f.value,
        contrib,
        impact: contrib > 0.15 ? 'increases_risk' : contrib < -0.05 ? 'reduces_risk' : 'neutral',
      };
    })
    .sort((a, b) => Math.abs(b.contrib) - Math.abs(a.contrib))
    .slice(0, 5)
    .map(({ name, value, impact }) => ({ name, value, impact }));

  return {
    applicable: true,
    modelName: MODEL_NAME,
    modelVersion: onnxRuntimeActive ? MODEL_VERSION : `${MODEL_VERSION}-fallback`,
    label,
    confidenceScore: roundedScore,
    disclaimer: DISCLAIMER,
    topFeatures: contributions,
  };
}

function computeFallbackLogisticScore(vector: number[]): number {
  let logit = -3.1;
  for (let i = 0; i < FEATURE_NAMES.length; i++) {
    const name = FEATURE_NAMES[i];
    const weight = FEATURE_WEIGHTS[name] ?? 0;
    logit += vector[i] * weight;
  }
  return 1 / (1 + Math.exp(-logit));
}

export function getAiModelStatus(): {
  modelName: string;
  version: string;
  onnxRuntimeActive: boolean;
  featureCount: number;
  disclaimer: string;
} {
  return {
    modelName: MODEL_NAME,
    version: onnxRuntimeActive ? MODEL_VERSION : `${MODEL_VERSION}-fallback`,
    onnxRuntimeActive,
    featureCount: FEATURE_NAMES.length,
    disclaimer: DISCLAIMER,
  };
}
