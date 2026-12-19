import { Router } from 'express';
import { getSettings, updateSettings } from '../controllers/settingsController';
import { authenticate } from '../middleware/auth';
import { validateBody } from '../middleware/validate';
import { updateSettingsSchema } from '../validators/schemas';

const router = Router();
router.use(authenticate);

router.get('/', getSettings);
router.patch('/', validateBody(updateSettingsSchema), updateSettings);

export default router;
