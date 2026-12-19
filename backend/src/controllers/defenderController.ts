import { NextFunction, Response } from 'express';
import { AuthenticatedRequest } from '../middleware/auth';
import {
  getDefenderStatus,
  getDefenderThreatHistory,
  triggerDefenderScan,
} from '../services/defender/defenderService';
import { UnauthorizedError } from '../utils/errors';

export async function defenderStatus(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const status = await getDefenderStatus();
    res.json({ success: true, data: status });
  } catch (err) {
    next(err);
  }
}

export async function defenderHistory(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const history = await getDefenderThreatHistory();
    res.json({ success: true, data: history });
  } catch (err) {
    next(err);
  }
}

export async function defenderScan(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const { scanType } = req.body as { scanType: 'QuickScan' | 'FullScan' };
    const result = await triggerDefenderScan(scanType);
    res.json({ success: true, data: result });
  } catch (err) {
    next(err);
  }
}
