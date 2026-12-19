import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  calculateBufferSha256,
  calculateFileSha256,
  detectFileTypeFromHeader,
} from '../services/hashing/hashService';
import { hashDatabase } from '../services/malware/hashDatabase';
import { analyzeFile, classifySeverity } from '../services/malware/threatEngine';
import { analyzePEBuffer, calculateShannonEntropy } from '../services/pe-analysis/peAnalyzer';
import { getAiModelStatus, runAiAnalysis } from '../services/ai-detection/onnxInference';
import {
  permanentlyDeleteQuarantinedFile,
  quarantineLocalFile,
  restoreQuarantinedFile,
  verifyQuarantineIntegrity,
} from '../services/quarantine/quarantineService';
import {
  RansomwareDetector,
  runSafeRansomwareSimulation,
} from '../services/ransomware/ransomwareDetector';
import { parseYaraRuleset, yaraEngine } from '../services/signatures/yaraEngine';
import { sanitizeLocalPath } from '../utils/pathSafety';

// Harmless standard EICAR antivirus test string
const EICAR_STRING =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

let tempDir: string;

beforeAll(async () => {
  tempDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'kunalshield-test-'));
});

afterAll(async () => {
  if (tempDir && fs.existsSync(tempDir)) {
    await fs.promises.rm(tempDir, { recursive: true, force: true });
  }
});

describe('Security Engine - Hashing & File Type Detection', () => {
  it('computes exact SHA-256 for EICAR test string and matches hash database', () => {
    const sha256 = calculateBufferSha256(Buffer.from(EICAR_STRING, 'ascii'));
    expect(sha256).toBe(EICAR_SHA256);

    const match = hashDatabase.lookup(sha256);
    expect(match).not.toBeNull();
    expect(match?.family).toBe('EICAR-Test-File');
  });

  it('computes streaming file SHA-256 on disk accurately', async () => {
    const samplePath = path.join(tempDir, 'stream_sample.txt');
    const content = 'KunalShield streaming SHA-256 verification payload';
    await fs.promises.writeFile(samplePath, content, 'utf8');

    const fileHash = await calculateFileSha256(samplePath);
    const bufHash = calculateBufferSha256(Buffer.from(content, 'utf8'));
    expect(fileHash).toBe(bufHash);
  });

  it('detects MZ executable magic bytes and flags extension spoofing', () => {
    const mzHeader = Buffer.from([0x4d, 0x5a, 0x90, 0x00]);
    const exeCheck = detectFileTypeFromHeader(mzHeader, '.exe');
    expect(exeCheck.mimeCategory).toBe('executable');
    expect(exeCheck.extensionSpoofed).toBe(false);

    const spoofCheck = detectFileTypeFromHeader(mzHeader, '.pdf');
    expect(spoofCheck.mimeCategory).toBe('executable');
    expect(spoofCheck.extensionSpoofed).toBe(true);
  });
});

describe('Security Engine - YARA Rule Engine', () => {
  it('matches built-in EICAR and suspicious PowerShell YARA rules', () => {
    const eicarMatches = yaraEngine.scanBuffer(Buffer.from(EICAR_STRING, 'ascii'));
    expect(eicarMatches.some((m) => m.ruleName === 'EICAR_Test_File')).toBe(true);

    const psPayload = Buffer.from('powershell.exe -NoP -EncodedCommand SQBFAFgA', 'utf8');
    const psMatches = yaraEngine.scanBuffer(psPayload);
    expect(psMatches.some((m) => m.ruleName === 'Suspicious_PowerShell_EncodedCommand')).toBe(true);
  });

  it('handles invalid YARA rules safely without crashing', () => {
    const invalidRule = `
rule Broken_Rule {
  strings:
    $a = "test"
}
`;
    const { rules, errors } = parseYaraRuleset(invalidRule, 'broken.yar');
    expect(rules.length).toBe(0);
    expect(errors.length).toBe(1);
  });
});

describe('Security Engine - PE Analysis & Entropy', () => {
  it('calculates Shannon entropy accurately and parses minimal PE headers', async () => {
    const zeroBuf = Buffer.alloc(256, 0);
    expect(calculateShannonEntropy(zeroBuf)).toBe(0);

    // Construct minimal valid PE32 header in memory
    const peBuf = Buffer.alloc(512, 0);
    peBuf[0] = 0x4d; // M
    peBuf[1] = 0x5a; // Z
    peBuf.writeUInt32LE(0x80, 0x3c); // e_lfanew = 0x80
    peBuf.write('PE\0\0', 0x80, 'ascii');
    peBuf.writeUInt16LE(0x8664, 0x84); // AMD64
    peBuf.writeUInt16LE(1, 0x86); // 1 section
    peBuf.writeUInt16LE(240, 0x94); // SizeOfOptionalHeader
    peBuf.writeUInt16LE(0x20b, 0x98); // PE32+ magic

    // Section header starts at 0x98 + 240 = 0x188
    peBuf.write('UPX0\0\0\0\0', 0x188, 'ascii');
    peBuf.writeUInt32LE(0xe0000020, 0x188 + 36); // RWX

    const pe = analyzePEBuffer(peBuf);
    expect(pe.isPE).toBe(true);
    expect(pe.architecture).toBe('PE32+ (64-bit)');
    expect(pe.sections?.length).toBe(1);
    expect(pe.indicators.some((i) => i.includes('RWX'))).toBe(true);
    expect(pe.indicators.some((i) => i.includes('UPX0'))).toBe(true);

    const ai = await runAiAnalysis(peBuf, pe, false);
    expect(ai.applicable).toBe(true);
    expect(ai.confidenceScore).toBeGreaterThan(0);
    expect(ai.confidenceScore).toBeLessThanOrEqual(1);
    expect(getAiModelStatus().onnxRuntimeActive).toBe(true);
  });
});

describe('Security Engine - Threat Assessment & Risk Classification', () => {
  it('classifies matched signature file as high/critical and clean text as clean', async () => {
    const testSigFile = path.join(tempDir, 'test_sig_sample.txt');
    const payload = 'KunalShield-Harmless-Signature-Test-Payload-v1';
    await fs.promises.writeFile(testSigFile, payload, 'ascii');
    const sigHash = calculateBufferSha256(Buffer.from(payload, 'ascii'));

    hashDatabase.addSignatures([
      {
        sha256: sigHash,
        family: 'Test-Harmless-Sample',
        category: 'test_signature',
        severity: 'high',
        source: 'UnitTest',
        version: '1.0',
        description: 'Harmless unit test signature',
      },
    ]);

    const report = await analyzeFile(testSigFile);
    expect(['high', 'critical']).toContain(report.severity);
    expect(report.findings.length).toBeGreaterThanOrEqual(1);

    const cleanFile = path.join(tempDir, 'notes.txt');
    await fs.promises.writeFile(cleanFile, 'Hello KunalShield, this is a normal text file.', 'utf8');
    const cleanReport = await analyzeFile(cleanFile);
    expect(cleanReport.severity).toBe('clean');
    expect(classifySeverity(0, false, false)).toBe('clean');
  });
});

describe('Security Engine - Ransomware Heuristics & Safe Simulation', () => {
  it('detects burst modifications and mass renames in safe simulation', async () => {
    const sim = await runSafeRansomwareSimulation();
    expect(sim.filesCreated).toBe(20);
    expect(sim.cleanedUp).toBe(true);
    expect(sim.alert.triggered).toBe(true);
    expect(['high', 'critical']).toContain(sim.alert.severity);
  });

  it('does not trigger on low-volume normal writes', () => {
    const detector = new RansomwareDetector();
    const alert = detector.recordEvent({
      type: 'modify',
      filePath: path.join(tempDir, 'normal.docx'),
      timestamp: Date.now(),
    });
    expect(alert.triggered).toBe(false);
    expect(alert.severity).toBe('clean');
  });
});

describe('Security Engine - Quarantine & Path Safety', () => {
  it('quarantines, verifies integrity, and restores a file safely', async () => {
    const targetFile = path.join(tempDir, 'quarantine_sample.txt');
    await fs.promises.writeFile(targetFile, 'Sample quarantine test payload', 'utf8');
    const expectedHash = calculateBufferSha256(Buffer.from('Sample quarantine test payload', 'utf8'));

    const qRes = await quarantineLocalFile(targetFile);
    expect(qRes.integrityVerified).toBe(true);
    expect(qRes.sha256).toBe(expectedHash);
    expect(fs.existsSync(targetFile)).toBe(false);
    expect(fs.existsSync(qRes.quarantinePath)).toBe(true);

    const intact = await verifyQuarantineIntegrity(qRes.quarantinePath, expectedHash);
    expect(intact).toBe(true);

    const restored = await restoreQuarantinedFile(
      qRes.quarantinePath,
      targetFile,
      expectedHash,
      true
    );
    expect(restored.restoredPath).toBe(path.normalize(targetFile));
    expect(fs.existsSync(targetFile)).toBe(true);
    expect(fs.existsSync(qRes.quarantinePath)).toBe(false);

    await permanentlyDeleteQuarantinedFile(qRes.quarantinePath);
  });

  it('rejects path traversal and UNC network paths', () => {
    expect(() => sanitizeLocalPath('C:\\Users\\..\\Windows\\System32')).toThrow();
    expect(() => sanitizeLocalPath('\\\\attacker-server\\share\\file.exe')).toThrow();
    expect(() => sanitizeLocalPath('relative\\path.txt')).toThrow();
  });
});
