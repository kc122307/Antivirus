import { Router } from 'express';
import {
  browseDirectories,
  cancelScan,
  getScanDetails,
  listScans,
  pickLocalFolder,
  startCustomScan,
  startFullScan,
  startQuickScan,
} from '../controllers/scanController';
import { authenticate } from '../middleware/auth';
import { validateBody } from '../middleware/validate';
import { customScanSchema, fullScanSchema, quickScanSchema } from '../validators/schemas';

const router = Router();
router.use(authenticate);

router.get('/browse', browseDirectories);
router.post('/pick-folder', pickLocalFolder);
router.post('/quick', validateBody(quickScanSchema), startQuickScan);
router.post('/full', validateBody(fullScanSchema), startFullScan);
router.post('/custom', validateBody(customScanSchema), startCustomScan);
router.get('/', listScans);
router.get('/:id', getScanDetails);
router.post('/:id/cancel', cancelScan);

export default router;
