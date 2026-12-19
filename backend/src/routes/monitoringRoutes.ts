import { Router } from 'express';
import {
  addMonitoredFolder,
  getMonitoringEvents,
  getMonitoringStatus,
  getSystemActivity,
  removeMonitoredFolder,
  startMonitoring,
  stopMonitoring,
  triggerSafeRansomwareTest,
} from '../controllers/monitoringController';
import { authenticate } from '../middleware/auth';
import { validateBody } from '../middleware/validate';
import { addMonitoredFolderSchema } from '../validators/schemas';

const router = Router();
router.use(authenticate);

router.get('/status', getMonitoringStatus);
router.get('/events', getMonitoringEvents);
router.get('/activity', getSystemActivity);
router.post('/folders', validateBody(addMonitoredFolderSchema), addMonitoredFolder);
router.delete('/folders/:id', removeMonitoredFolder);
router.post('/start', startMonitoring);
router.post('/stop', stopMonitoring);
router.post('/ransomware-test', triggerSafeRansomwareTest);

export default router;
