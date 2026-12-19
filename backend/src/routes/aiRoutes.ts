import { Router } from 'express';
import {
  getAiAnalysisById,
  getAiStatus,
  getModelInfo,
  getSignaturesInfo,
} from '../controllers/aiController';
import { authenticate } from '../middleware/auth';

const router = Router();
router.use(authenticate);

router.get('/status', getAiStatus);
router.get('/model-info', getModelInfo);
router.get('/signatures', getSignaturesInfo);
router.get('/analysis/:id', getAiAnalysisById);

export default router;
