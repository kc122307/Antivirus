import { PEAnalysisSummary } from '../../models/types';
import { calculateShannonEntropy } from '../pe-analysis/peAnalyzer';

export interface ExtractedPEFeatures {
  vector: number[];
  namedFeatures: Array<{ name: string; value: number }>;
}

export const FEATURE_NAMES = [
  'log_file_size',
  'overall_entropy',
  'section_count',
  'max_section_entropy',
  'mean_section_entropy',
  'rwx_section_count',
  'has_packer_section',
  'suspicious_import_count',
  'imported_dll_count',
  'is_unsigned',
  'extension_spoofed',
  'printable_ascii_ratio',
] as const;

export function extractEMBERInspiredFeatures(
  buffer: Buffer,
  pe: PEAnalysisSummary,
  extensionSpoofed: boolean
): ExtractedPEFeatures {
  const sample = buffer.subarray(0, Math.min(buffer.length, 512 * 1024));
  const overallEntropy = calculateShannonEntropy(sample);

  let printableCount = 0;
  for (let i = 0; i < sample.length; i++) {
    const b = sample[i];
    if (b >= 0x20 && b <= 0x7e) printableCount++;
  }
  const printableRatio = sample.length > 0 ? printableCount / sample.length : 0;

  const sections = pe.sections || [];
  const sectionCount = sections.length;
  const maxSectionEntropy =
    sections.length > 0 ? Math.max(...sections.map((s) => s.entropy)) : overallEntropy;
  const meanSectionEntropy =
    sections.length > 0
      ? sections.reduce((sum, s) => sum + s.entropy, 0) / sections.length
      : overallEntropy;
  const rwxCount = sections.filter((s) => s.permissions === 'RWX').length;
  const hasPacker = pe.indicators.some((ind) => ind.includes('Packer/obfuscator')) ? 1 : 0;
  const suspiciousImports = pe.suspiciousImports?.length || 0;
  const importedDlls = pe.importedDlls?.length || 0;
  const isUnsigned = pe.isPE && !pe.isSigned ? 1 : 0;
  const logSize = Math.log10(Math.max(1, buffer.length));

  const values = [
    Number(logSize.toFixed(4)),
    Number(overallEntropy.toFixed(4)),
    sectionCount,
    Number(maxSectionEntropy.toFixed(4)),
    Number(meanSectionEntropy.toFixed(4)),
    rwxCount,
    hasPacker,
    suspiciousImports,
    importedDlls,
    isUnsigned,
    extensionSpoofed ? 1 : 0,
    Number(printableRatio.toFixed(4)),
  ];

  return {
    vector: values,
    namedFeatures: FEATURE_NAMES.map((name, idx) => ({
      name,
      value: values[idx],
    })),
  };
}
