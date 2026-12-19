import { Router } from 'express';
import { getOverview, getRecentActivity, getStatistics } from '../controllers/dashboardController';
import { authenticate } from '../middleware/auth';

const router = Router();
router.use(authenticate);

router.get('/overview', getOverview);
router.get('/statistics', getStatistics);
router.get('/recent-activity', getRecentActivity);

export default router;
