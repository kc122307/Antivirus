import { PEAnalysisSummary } from '../../models/types';

const MACHINE_TYPES: Record<number, string> = {
  0x014c: 'x86 (IMAGE_FILE_MACHINE_I386)',
  0x8664: 'x64 (IMAGE_FILE_MACHINE_AMD64)',
  0xaa64: 'ARM64 (IMAGE_FILE_MACHINE_ARM64)',
  0x01c0: 'ARM (IMAGE_FILE_MACHINE_ARM)',
};

const SUBSYSTEMS: Record<number, string> = {
  1: 'Native',
  2: 'Windows GUI',
  3: 'Windows CUI (Console)',
  7: 'POSIX CUI',
  9: 'Windows CE GUI',
  10: 'EFI Application',
};

const SUSPICIOUS_APIS = new Set([
  'VirtualAllocEx',
  'WriteProcessMemory',
  'CreateRemoteThread',
  'NtUnmapViewOfSection',
  'QueueUserAPC',
  'SetWindowsHookExA',
  'SetWindowsHookExW',
  'GetAsyncKeyState',
  'CryptEncrypt',
  'CryptAcquireContextA',
  'CryptAcquireContextW',
  'URLDownloadToFileA',
  'URLDownloadToFileW',
  'WinExec',
  'ShellExecuteA',
  'ShellExecuteW',
  'IsDebuggerPresent',
  'CheckRemoteDebuggerPresent',
  'AdjustTokenPrivileges',
  'OpenProcessToken',
  'RegSetValueExA',
  'RegSetValueExW',
]);

const KNOWN_PACKER_SECTIONS = new Set([
  'UPX0',
  'UPX1',
  'UPX2',
  '.aspack',
  '.adata',
  '.petite',
  '.mpress1',
  '.mpress2',
  '.vmp0',
  '.vmp1',
  '.themida',
  'MEW',
]);

export function calculateShannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]]++;
  }
  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

function rvaToFileOffset(
  rva: number,
  sections: Array<{ virtualAddress: number; virtualSize: number; rawOffset: number; rawSize: number }>
): number | null {
  for (const s of sections) {
    const size = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + size) {
      const offset = rva - s.virtualAddress + s.rawOffset;
      return offset >= 0 ? offset : null;
    }
  }
  return null;
}

function readNullTerminatedAscii(buf: Buffer, offset: number, maxLen = 256): string {
  if (offset < 0 || offset >= buf.length) return '';
  const end = Math.min(buf.length, offset + maxLen);
  let i = offset;
  while (i < end && buf[i] !== 0) i++;
  return buf.subarray(offset, i).toString('ascii');
}

export function analyzePEBuffer(buf: Buffer): PEAnalysisSummary {
  if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    return { isPE: false, indicators: [] };
  }

  const peOffset = buf.readUInt32LE(0x3c);
  if (peOffset + 24 >= buf.length) {
    return { isPE: false, indicators: ['Truncated DOS/PE header'] };
  }

  if (
    buf[peOffset] !== 0x50 ||
    buf[peOffset + 1] !== 0x45 ||
    buf[peOffset + 2] !== 0x00 ||
    buf[peOffset + 3] !== 0x00
  ) {
    return { isPE: false, indicators: [] };
  }

  const coffOffset = peOffset + 4;
  const machine = buf.readUInt16LE(coffOffset);
  const numberOfSections = buf.readUInt16LE(coffOffset + 2);
  const timeDateStamp = buf.readUInt32LE(coffOffset + 4);
  const sizeOfOptionalHeader = buf.readUInt16LE(coffOffset + 16);

  const optOffset = coffOffset + 20;
  if (optOffset + sizeOfOptionalHeader > buf.length || sizeOfOptionalHeader < 24) {
    return { isPE: true, machine: MACHINE_TYPES[machine] || `0x${machine.toString(16)}`, indicators: ['Truncated Optional Header'] };
  }

  const magic = buf.readUInt16LE(optOffset);
  const isPE32Plus = magic === 0x20b;
  const addressOfEntryPoint = buf.readUInt32LE(optOffset + 16);
  const subsystemOffset = optOffset + 68;
  const subsystem = subsystemOffset + 2 <= buf.length ? buf.readUInt16LE(subsystemOffset) : 0;

  const dataDirStart = optOffset + (isPE32Plus ? 112 : 96);
  const numDataDirs = Math.min(
    16,
    optOffset + sizeOfOptionalHeader >= dataDirStart
      ? Math.floor((optOffset + sizeOfOptionalHeader - dataDirStart) / 8)
      : 0
  );

  // Security DataDirectory (index 4) holds file offset & size of Authenticode certificate table
  let isSigned = false;
  let importRva = 0;
  let exportRva = 0;
  if (numDataDirs > 0) {
    exportRva = buf.readUInt32LE(dataDirStart);
  }
  if (numDataDirs > 1) {
    importRva = buf.readUInt32LE(dataDirStart + 8);
  }
  if (numDataDirs > 4) {
    const certOffset = buf.readUInt32LE(dataDirStart + 4 * 8);
    const certSize = buf.readUInt32LE(dataDirStart + 4 * 8 + 4);
    isSigned = certOffset > 0 && certSize > 0 && certOffset + certSize <= buf.length;
  }

  // Parse section headers
  const sectionTableOffset = optOffset + sizeOfOptionalHeader;
  const sections: NonNullable<PEAnalysisSummary['sections']> = [];
  const rawSections: Array<{ virtualAddress: number; virtualSize: number; rawOffset: number; rawSize: number; name: string }> = [];
  const indicators: string[] = [];

  const maxSections = Math.min(numberOfSections, 96);
  for (let i = 0; i < maxSections; i++) {
    const sOff = sectionTableOffset + i * 40;
    if (sOff + 40 > buf.length) break;

    const rawName = buf.subarray(sOff, sOff + 8).toString('ascii').replace(/\0.*$/, '');
    const virtualSize = buf.readUInt32LE(sOff + 8);
    const virtualAddress = buf.readUInt32LE(sOff + 12);
    const rawSize = buf.readUInt32LE(sOff + 16);
    const rawOffset = buf.readUInt32LE(sOff + 20);
    const characteristics = buf.readUInt32LE(sOff + 36);

    const canRead = (characteristics & 0x40000000) !== 0;
    const canWrite = (characteristics & 0x80000000) !== 0;
    const canExec = (characteristics & 0x20000000) !== 0;
    const perms = `${canRead ? 'R' : '-'}${canWrite ? 'W' : '-'}${canExec ? 'X' : '-'}`;

    let entropy = 0;
    if (rawSize > 0 && rawOffset < buf.length) {
      const sliceEnd = Math.min(buf.length, rawOffset + rawSize);
      entropy = calculateShannonEntropy(buf.subarray(rawOffset, sliceEnd));
    }

    const isRwx = canRead && canWrite && canExec;
    const isPackedName = KNOWN_PACKER_SECTIONS.has(rawName);
    const isHighEntropy = entropy >= 7.2 && rawSize > 512;
    const suspicious = isRwx || isPackedName || isHighEntropy;

    if (isRwx) {
      indicators.push(`Section "${rawName}" has RWX (Read-Write-Execute) permissions`);
    }
    if (isPackedName) {
      indicators.push(`Packer/obfuscator section name detected: "${rawName}"`);
    }
    if (isHighEntropy) {
      indicators.push(`High Shannon entropy (${entropy}) in section "${rawName}" (possible packing/encryption)`);
    }

    sections.push({
      name: rawName || `(unnamed-${i})`,
      virtualSize,
      rawSize,
      entropy,
      permissions: perms,
      suspicious,
    });

    rawSections.push({
      name: rawName,
      virtualAddress,
      virtualSize,
      rawOffset,
      rawSize,
    });
  }

  // Parse Import Directory
  const importedDlls: string[] = [];
  const suspiciousImports: string[] = [];

  if (importRva > 0) {
    const importTableOffset = rvaToFileOffset(importRva, rawSections);
    if (importTableOffset !== null) {
      for (let idx = 0; idx < 128; idx++) {
        const descOff = importTableOffset + idx * 20;
        if (descOff + 20 > buf.length) break;
        const originalFirstThunk = buf.readUInt32LE(descOff);
        const nameRva = buf.readUInt32LE(descOff + 12);
        const firstThunk = buf.readUInt32LE(descOff + 16);
        if (nameRva === 0 && firstThunk === 0) break;

        const nameOff = rvaToFileOffset(nameRva, rawSections);
        if (nameOff !== null) {
          const dllName = readNullTerminatedAscii(buf, nameOff, 128);
          if (dllName) importedDlls.push(dllName);
        }

        const thunkRva = originalFirstThunk !== 0 ? originalFirstThunk : firstThunk;
        const thunkOff = rvaToFileOffset(thunkRva, rawSections);
        if (thunkOff !== null) {
          const entrySize = isPE32Plus ? 8 : 4;
          for (let t = 0; t < 256; t++) {
            const tOff = thunkOff + t * entrySize;
            if (tOff + entrySize > buf.length) break;

            let isOrdinal = false;
            let hintNameRva = 0;
            if (isPE32Plus) {
              const low = buf.readUInt32LE(tOff);
              const high = buf.readUInt32LE(tOff + 4);
              if (low === 0 && high === 0) break;
              isOrdinal = (high & 0x80000000) !== 0;
              hintNameRva = low;
            } else {
              const val = buf.readUInt32LE(tOff);
              if (val === 0) break;
              isOrdinal = (val & 0x80000000) !== 0;
              hintNameRva = val & 0x7fffffff;
            }

            if (!isOrdinal && hintNameRva > 0) {
              const fnOff = rvaToFileOffset(hintNameRva, rawSections);
              if (fnOff !== null && fnOff + 2 < buf.length) {
                const fnName = readNullTerminatedAscii(buf, fnOff + 2, 128);
                if (SUSPICIOUS_APIS.has(fnName) && !suspiciousImports.includes(fnName)) {
                  suspiciousImports.push(fnName);
                }
              }
            }
          }
        }
      }
    }
  }

  if (suspiciousImports.length >= 3) {
    indicators.push(
      `Multiple sensitive Windows APIs imported: ${suspiciousImports.slice(0, 6).join(', ')}`
    );
  }

  if (!isSigned) {
    indicators.push('No Authenticode digital signature table present (common in unsigned/custom binaries)');
  }

  return {
    isPE: true,
    machine: MACHINE_TYPES[machine] || `0x${machine.toString(16)}`,
    architecture: isPE32Plus ? 'PE32+ (64-bit)' : 'PE32 (32-bit)',
    entryPoint: `0x${addressOfEntryPoint.toString(16).toUpperCase()}`,
    subsystem: SUBSYSTEMS[subsystem] || `Subsystem ${subsystem}`,
    timestamp: timeDateStamp > 0 ? new Date(timeDateStamp * 1000).toISOString() : 'Zero/Stripped',
    isSigned,
    sections,
    suspiciousImports,
    importedDlls,
    exportsCount: exportRva > 0 ? 1 : 0,
    indicators,
  };
}
