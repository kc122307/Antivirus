import { NextFunction, Response } from 'express';
import { getDb, isValidId } from '../config/database';
import { AuthenticatedRequest } from '../middleware/auth';
import { getAiModelStatus } from '../services/ai-detection/onnxInference';
import { hashDatabase } from '../services/malware/hashDatabase';
import { yaraEngine } from '../services/signatures/yaraEngine';
import { BadRequestError, NotFoundError, UnauthorizedError } from '../utils/errors';

export async function getAiStatus(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const modelStatus = getAiModelStatus();
    const db = getDb();

    const rows = db
      .prepare(`SELECT aiAnalysis FROM scanResults WHERE userId = ? AND aiAnalysis IS NOT NULL`)
      .all(req.user.id) as Array<{ aiAnalysis: string }>;

    let totalAnalyzed = 0;
    let maliciousIndicatorsCount = 0;
    let suspiciousCount = 0;

    for (const r of rows) {
      try {
        const parsed = JSON.parse(r.aiAnalysis) as { applicable?: boolean; label?: string };
        if (parsed.applicable) {
          totalAnalyzed++;
          if (parsed.label === 'malicious_indicators') maliciousIndicatorsCount++;
          else if (parsed.label === 'suspicious') suspiciousCount++;
        }
      } catch {
        // ignore malformed row
      }
    }

    res.json({
      success: true,
      data: {
        ...modelStatus,
        statistics: {
          totalPeAnalyzed: totalAnalyzed,
          maliciousIndicatorsCount,
          suspiciousCount,
        },
        signatures: {
          hashDatabase: hashDatabase.getMetadata(),
          yara: yaraEngine.getInfo(),
        },
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function getModelInfo(
  _req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const status = getAiModelStatus();
    res.json({
      success: true,
      data: {
        ...status,
        datasetReference: 'EMBER (Endgame Malware Benchmark for Research) static PE feature space',
        privacyGuarantee: 'All inference runs 100% locally in Node.js; no user files are uploaded to external AI APIs.',
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function getAiAnalysisById(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid analysis ID');

    const result = getDb()
      .prepare(`SELECT * FROM scanResults WHERE id = ? AND userId = ?`)
      .get(id, req.user.id);
    if (!result) throw new NotFoundError('Scan result not found');

    res.json({
      success: true,
      data: {
        fileName: result.fileName,
        filePath: result.filePath,
        sha256: result.sha256,
        severity: result.severity,
        riskScore: result.riskScore,
        aiAnalysis: result.aiAnalysis ? JSON.parse(String(result.aiAnalysis)) : undefined,
        peAnalysis: result.peAnalysis ? JSON.parse(String(result.peAnalysis)) : undefined,
        findings: JSON.parse(String(result.findings || '[]')),
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function getSignaturesInfo(
  _req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    res.json({
      success: true,
      data: {
        hashDatabase: hashDatabase.getMetadata(),
        yara: {
          ...yaraEngine.getInfo(),
          rules: yaraEngine.listRules(),
        },
      },
    });
  } catch (err) {
    next(err);
  }
}
