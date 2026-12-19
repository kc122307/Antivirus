import { Router } from 'express';
import {
  analyzeWebUrl,
  getNetworkOverview,
  getRecommendations,
  scanVulnerabilities,
  shredFile,
} from '../controllers/securitySuiteController';
import { authenticate } from '../middleware/auth';
import { validateBody } from '../middleware/validate';
import { analyzeUrlSchema, shredFileSchema } from '../validators/schemas';

const router = Router();
router.use(authenticate);

router.get('/recommendations', getRecommendations);
router.get('/vulnerability/scan', scanVulnerabilities);
router.get('/network/overview', getNetworkOverview);
router.post('/web/analyze', validateBody(analyzeUrlSchema), analyzeWebUrl);
router.post('/privacy/shred', validateBody(shredFileSchema), shredFile);

export default router;
