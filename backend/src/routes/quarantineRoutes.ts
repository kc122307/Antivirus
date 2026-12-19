import { Router } from 'express';
import {
  deleteQuarantineItem,
  getQuarantineItem,
  listQuarantine,
  restoreQuarantineItem,
} from '../controllers/quarantineController';
import { authenticate } from '../middleware/auth';
import { validateBody } from '../middleware/validate';
import { deleteQuarantineSchema, restoreQuarantineSchema } from '../validators/schemas';

const router = Router();
router.use(authenticate);

router.get('/', listQuarantine);
router.get('/:id', getQuarantineItem);
router.post('/:id/restore', validateBody(restoreQuarantineSchema), restoreQuarantineItem);
router.delete('/:id', validateBody(deleteQuarantineSchema), deleteQuarantineItem);

export default router;
