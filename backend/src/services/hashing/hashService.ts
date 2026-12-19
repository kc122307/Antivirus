import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export interface FileMetadata {
  fileName: string;
  filePath: string;
  fileSize: number;
  extension: string;
  detectedFileType: string;
  mimeCategory: string;
  extensionSpoofed: boolean;
  createdAt: Date;
  modifiedAt: Date;
}

interface MagicSignature {
  type: string;
  category: string;
  expectedExtensions: string[];
  match: (buf: Buffer) => boolean;
}

const MAGIC_SIGNATURES: MagicSignature[] = [
  {
    type: 'Windows PE Executable (MZ)',
    category: 'executable',
    expectedExtensions: ['.exe', '.dll', '.sys', '.scr', '.ocx', '.cpl', '.drv', '.efi'],
    match: (b) => b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a,
  },
  {
    type: 'ELF Executable',
    category: 'executable',
    expectedExtensions: ['.elf', '.so', '.bin', ''],
    match: (b) => b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46,
  },
  {
    type: 'PDF Document',
    category: 'document',
    expectedExtensions: ['.pdf'],
    match: (b) => b.length >= 5 && b.subarray(0, 5).toString('ascii') === '%PDF-',
  },
  {
    type: 'ZIP / Office OpenXML Archive',
    category: 'archive',
    expectedExtensions: ['.zip', '.docx', '.xlsx', '.pptx', '.jar', '.apk', '.vsix'],
    match: (b) => b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 0x03 || b[2] === 0x05),
  },
  {
    type: 'RAR Archive',
    category: 'archive',
    expectedExtensions: ['.rar'],
    match: (b) => b.length >= 4 && b[0] === 0x52 && b[1] === 0x61 && b[2] === 0x72 && b[3] === 0x21,
  },
  {
    type: '7-Zip Archive',
    category: 'archive',
    expectedExtensions: ['.7z'],
    match: (b) =>
      b.length >= 6 &&
      b[0] === 0x37 &&
      b[1] === 0x7a &&
      b[2] === 0xbc &&
      b[3] === 0xaf &&
      b[4] === 0x27 &&
      b[5] === 0x1c,
  },
  {
    type: 'GZIP Archive',
    category: 'archive',
    expectedExtensions: ['.gz', '.tgz'],
    match: (b) => b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b,
  },
  {
    type: 'PNG Image',
    category: 'image',
    expectedExtensions: ['.png'],
    match: (b) =>
      b.length >= 8 &&
      b[0] === 0x89 &&
      b[1] === 0x50 &&
      b[2] === 0x4e &&
      b[3] === 0x47 &&
      b[4] === 0x0d &&
      b[5] === 0x0a &&
      b[6] === 0x1a &&
      b[7] === 0x0a,
  },
  {
    type: 'JPEG Image',
    category: 'image',
    expectedExtensions: ['.jpg', '.jpeg'],
    match: (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff,
  },
  {
    type: 'Windows LNK Shortcut',
    category: 'shortcut',
    expectedExtensions: ['.lnk'],
    match: (b) => b.length >= 4 && b[0] === 0x4c && b[1] === 0x00 && b[2] === 0x00 && b[3] === 0x00,
  },
];

const SCRIPT_EXTENSIONS = new Set([
  '.ps1',
  '.psm1',
  '.bat',
  '.cmd',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.wsf',
  '.hta',
  '.py',
  '.sh',
]);

/**
 * Computes SHA-256 hash using streaming I/O so large files do not exhaust memory.
 */
export function calculateFileSha256(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath, { highWaterMark: 64 * 1024 });

    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', (err) => reject(err));
  });
}

export function calculateBufferSha256(buffer: Buffer): string {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

export async function readMagicBytes(filePath: string, length = 32): Promise<Buffer> {
  const handle = await fs.promises.open(filePath, 'r');
  try {
    const buffer = Buffer.alloc(length);
    const { bytesRead } = await handle.read(buffer, 0, length, 0);
    return buffer.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
}

export function detectFileTypeFromHeader(
  headerBytes: Buffer,
  extension: string
): { detectedFileType: string; mimeCategory: string; extensionSpoofed: boolean } {
  const ext = extension.toLowerCase();

  for (const sig of MAGIC_SIGNATURES) {
    if (sig.match(headerBytes)) {
      const spoofed =
        sig.category === 'executable' &&
        ext !== '' &&
        !sig.expectedExtensions.includes(ext);
      return {
        detectedFileType: sig.type,
        mimeCategory: sig.category,
        extensionSpoofed: spoofed,
      };
    }
  }

  if (SCRIPT_EXTENSIONS.has(ext)) {
    return {
      detectedFileType: `Script (${ext})`,
      mimeCategory: 'script',
      extensionSpoofed: false,
    };
  }

  // Heuristic: check if mostly printable ASCII/UTF-8
  const isText =
    headerBytes.length > 0 &&
    headerBytes.every((b) => b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e));

  return {
    detectedFileType: isText ? 'Text / Data File' : 'Binary / Unknown',
    mimeCategory: isText ? 'text' : 'binary',
    extensionSpoofed: false,
  };
}

export async function extractFileMetadata(filePath: string): Promise<FileMetadata> {
  const stat = await fs.promises.stat(filePath);
  const fileName = path.basename(filePath);
  const extension = path.extname(fileName).toLowerCase();
  const header = await readMagicBytes(filePath, 64);
  const typeInfo = detectFileTypeFromHeader(header, extension);

  return {
    fileName,
    filePath,
    fileSize: stat.size,
    extension,
    detectedFileType: typeInfo.detectedFileType,
    mimeCategory: typeInfo.mimeCategory,
    extensionSpoofed: typeInfo.extensionSpoofed,
    createdAt: stat.birthtime,
    modifiedAt: stat.mtime,
  };
}
