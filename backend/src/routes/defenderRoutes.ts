import { Router } from 'express';
import { defenderHistory, defenderScan, defenderStatus } from '../controllers/defenderController';
import { authenticate } from '../middleware/auth';
import { validateBody } from '../middleware/validate';
import { defenderScanSchema } from '../validators/schemas';

const router = Router();
router.use(authenticate);

router.get('/status', defenderStatus);
router.get('/history', defenderHistory);
router.post('/scan', validateBody(defenderScanSchema), defenderScan);

export default router;
