import { Router } from 'express';
import {
  getThreat,
  getThreatInvestigation,
  listThreats,
  quarantineThreat,
  updateThreatStatus,
} from '../controllers/threatController';
import { authenticate } from '../middleware/auth';
import { validateBody } from '../middleware/validate';
import { updateThreatStatusSchema } from '../validators/schemas';

const router = Router();
router.use(authenticate);

router.get('/', listThreats);
router.get('/:id', getThreat);
router.get('/:id/investigation', getThreatInvestigation);
router.patch('/:id/status', validateBody(updateThreatStatusSchema), updateThreatStatus);
router.post('/:id/quarantine', quarantineThreat);

export default router;
