import { NextFunction, Response } from 'express';
import { AuthenticatedRequest } from '../middleware/auth';
import { getNetworkSecuritySnapshot } from '../services/network/networkService';
import { evaluateSecurityPosture } from '../services/posture/recommendationsService';
import { shredLocalFile } from '../services/privacy/shredderService';
import { runVulnerabilityAssessment } from '../services/vulnerability/vulnerabilityService';
import { analyzeUrlSafety } from '../services/web/urlAnalyzer';
import { BadRequestError, UnauthorizedError } from '../utils/errors';

export async function getRecommendations(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const report = await evaluateSecurityPosture(req.user.id);
    res.json({ success: true, data: report });
  } catch (err) {
    next(err);
  }
}

export async function scanVulnerabilities(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const report = await runVulnerabilityAssessment();
    res.json({ success: true, data: report });
  } catch (err) {
    next(err);
  }
}

export async function getNetworkOverview(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const snapshot = await getNetworkSecuritySnapshot();
    res.json({ success: true, data: snapshot });
  } catch (err) {
    next(err);
  }
}

export async function analyzeWebUrl(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const { url } = req.body as { url: string };
    try {
      const result = analyzeUrlSafety(url);
      res.json({ success: true, data: result });
    } catch (err) {
      throw new BadRequestError(err instanceof Error ? err.message : 'Invalid URL');
    }
  } catch (err) {
    next(err);
  }
}

export async function shredFile(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const { filePath, passes } = req.body as { filePath: string; passes?: number };
    const result = await shredLocalFile(filePath, passes ?? 3);
    res.json({ success: true, data: result });
  } catch (err) {
    next(err);
  }
}
