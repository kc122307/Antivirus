import { z } from 'zod';

export const registerSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters').max(80),
  email: z.string().trim().email('Valid email is required').toLowerCase(),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters')
    .max(128),
});

export const loginSchema = z.object({
  email: z.string().trim().email('Valid email is required').toLowerCase(),
  password: z.string().min(1, 'Password is required'),
});

export const quickScanSchema = z.object({
  extraPaths: z.array(z.string().trim().min(1)).max(10).optional(),
});

export const fullScanSchema = z.object({
  targetPaths: z.array(z.string().trim().min(1)).min(1, 'Select at least one path').max(20),
});

export const customScanSchema = z.object({
  targetPaths: z.array(z.string().trim().min(1)).min(1, 'Select at least one file or folder').max(30),
});

export const updateThreatStatusSchema = z.object({
  status: z.enum(['detected', 'quarantined', 'restored', 'deleted', 'ignored']),
});

export const restoreQuarantineSchema = z.object({
  confirmed: z.literal(true, {
    errorMap: () => ({ message: 'Explicit confirmation is required to restore a quarantined file' }),
  }),
  rescanBeforeRestore: z.boolean().optional().default(true),
});

export const deleteQuarantineSchema = z.object({
  confirmed: z.literal(true, {
    errorMap: () => ({ message: 'Explicit confirmation is required for permanent deletion' }),
  }),
});

export const addMonitoredFolderSchema = z.object({
  path: z.string().trim().min(1, 'Folder path is required'),
});

export const defenderScanSchema = z.object({
  scanType: z.enum(['QuickScan', 'FullScan']).default('QuickScan'),
});

export const updateSettingsSchema = z.object({
  realTimeProtectionEnabled: z.boolean().optional(),
  notificationPreferences: z
    .object({
      threatDetected: z.boolean().optional(),
      scanCompleted: z.boolean().optional(),
      ransomwareAlerts: z.boolean().optional(),
      defenderWarnings: z.boolean().optional(),
    })
    .optional(),
  scanPreferences: z
    .object({
      maxFileSizeMb: z.number().int().min(1).max(1024).optional(),
      skipHiddenFiles: z.boolean().optional(),
      enablePeAnalysis: z.boolean().optional(),
      enableAiInference: z.boolean().optional(),
      enableYara: z.boolean().optional(),
    })
    .optional(),
  ransomwareThresholds: z
    .object({
      maxModificationsPerWindow: z.number().int().min(5).max(500).optional(),
      windowSeconds: z.number().int().min(2).max(120).optional(),
      maxRenamesPerWindow: z.number().int().min(3).max(200).optional(),
    })
    .optional(),
});

export const analyzeUrlSchema = z.object({
  url: z.string().trim().min(3, 'Enter a valid URL').max(2048),
});

export const shredFileSchema = z.object({
  filePath: z.string().trim().min(1, 'File path is required'),
  passes: z.number().int().min(1).max(5).optional().default(3),
  confirmed: z.literal(true, {
    errorMap: () => ({ message: 'Explicit confirmation is required to permanently shred a file' }),
  }),
});
