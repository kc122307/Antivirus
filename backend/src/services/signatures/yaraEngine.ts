import { Severity } from '../../models/types';
import { logger } from '../../utils/logger';

export interface YaraRuleMeta {
  description?: string;
  author?: string;
  category?: string;
  severity?: Severity;
  reference?: string;
}

export interface YaraStringPattern {
  id: string;
  type: 'text' | 'hex' | 'regex';
  raw: string;
  nocase: boolean;
  wide: boolean;
  ascii: boolean;
  matcher: (buf: Buffer) => boolean;
}

export interface CompiledYaraRule {
  name: string;
  category: string;
  meta: YaraRuleMeta;
  strings: YaraStringPattern[];
  condition: string;
  sourceFile: string;
}

export interface YaraMatchResult {
  ruleName: string;
  category: string;
  description: string;
  severity: Severity;
  matchedStrings: string[];
  sourceFile: string;
}

function parseHexPattern(hexBody: string): (buf: Buffer) => boolean {
  const tokens = hexBody
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const bytes: Array<number | null> = [];

  for (const tok of tokens) {
    if (tok === '??' || tok === '?') {
      bytes.push(null);
    } else if (/^[0-9a-fA-F]{2}$/.test(tok)) {
      bytes.push(parseInt(tok, 16));
    } else {
      throw new Error(`Unsupported hex token in YARA rule: ${tok}`);
    }
  }

  if (bytes.length === 0) {
    return () => false;
  }

  return (buf: Buffer) => {
    if (buf.length < bytes.length) return false;
    outer: for (let i = 0; i <= buf.length - bytes.length; i++) {
      for (let j = 0; j < bytes.length; j++) {
        if (bytes[j] !== null && buf[i + j] !== bytes[j]) {
          continue outer;
        }
      }
      return true;
    }
    return false;
  };
}

function toUtf16LeBuffer(str: string): Buffer {
  return Buffer.from(str, 'utf16le');
}

function createTextMatcher(text: string, nocase: boolean, wide: boolean, ascii: boolean): (buf: Buffer) => boolean {
  const asciiBuf = Buffer.from(nocase ? text.toLowerCase() : text, 'utf8');
  const wideBuf = toUtf16LeBuffer(nocase ? text.toLowerCase() : text);

  return (buf: Buffer) => {
    const target = nocase ? Buffer.from(buf.toString('latin1').toLowerCase(), 'latin1') : buf;
    if (ascii && target.indexOf(asciiBuf) !== -1) {
      return true;
    }
    if (wide && target.indexOf(wideBuf) !== -1) {
      return true;
    }
    return false;
  };
}

export function parseYaraRuleset(
  content: string,
  sourceFile = 'builtin.yar',
  defaultCategory = 'general'
): { rules: CompiledYaraRule[]; errors: string[] } {
  const rules: CompiledYaraRule[] = [];
  const errors: string[] = [];

  // Strip // and /* */ comments
  const cleaned = content
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '');

  const ruleRegex = /rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([\s\S]*?)\n\}/g;
  let match: RegExpExecArray | null;

  while ((match = ruleRegex.exec(cleaned)) !== null) {
    const ruleName = match[1];
    const body = match[2];

    try {
      const meta: YaraRuleMeta = {};
      const strings: YaraStringPattern[] = [];

      const metaMatch = body.match(/meta:\s*([\s\S]*?)(?=strings:|condition:|$)/);
      if (metaMatch) {
        const metaLines = metaMatch[1].split('\n');
        for (const line of metaLines) {
          const kv = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"/);
          if (kv) {
            const key = kv[1] as keyof YaraRuleMeta;
            (meta as Record<string, string>)[key] = kv[2];
          }
        }
      }

      const stringsMatch = body.match(/strings:\s*([\s\S]*?)(?=condition:|$)/);
      if (stringsMatch) {
        const lines = stringsMatch[1].split('\n');
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;

          const textDef = trimmed.match(/^(\$[A-Za-z0-9_]*)\s*=\s*"((?:\\.|[^"\\])*)"(.*)$/);
          if (textDef) {
            const id = textDef[1];
            const unescaped = textDef[2]
              .replace(/\\n/g, '\n')
              .replace(/\\r/g, '\r')
              .replace(/\\t/g, '\t')
              .replace(/\\"/g, '"')
              .replace(/\\\\/g, '\\');
            const mods = textDef[3].toLowerCase();
            const nocase = mods.includes('nocase');
            const wide = mods.includes('wide');
            const ascii = mods.includes('ascii') || !wide;
            strings.push({
              id,
              type: 'text',
              raw: unescaped,
              nocase,
              wide,
              ascii,
              matcher: createTextMatcher(unescaped, nocase, wide, ascii),
            });
            continue;
          }

          const hexDef = trimmed.match(/^(\$[A-Za-z0-9_]*)\s*=\s*\{([^}]+)\}/);
          if (hexDef) {
            strings.push({
              id: hexDef[1],
              type: 'hex',
              raw: hexDef[2].trim(),
              nocase: false,
              wide: false,
              ascii: false,
              matcher: parseHexPattern(hexDef[2]),
            });
            continue;
          }

          const regexDef = trimmed.match(/^(\$[A-Za-z0-9_]*)\s*=\s*\/((?:\\\/|[^/])+)\/([a-z]*)/);
          if (regexDef) {
            const flags = regexDef[3].includes('i') ? 'i' : '';
            const re = new RegExp(regexDef[2], flags);
            strings.push({
              id: regexDef[1],
              type: 'regex',
              raw: regexDef[2],
              nocase: flags.includes('i'),
              wide: false,
              ascii: true,
              matcher: (buf: Buffer) => re.test(buf.toString('latin1')),
            });
          }
        }
      }

      const condMatch = body.match(/condition:\s*([\s\S]*)$/);
      if (!condMatch || !condMatch[1].trim()) {
        throw new Error(`Rule ${ruleName} is missing a condition block`);
      }

      rules.push({
        name: ruleName,
        category: meta.category || defaultCategory,
        meta,
        strings,
        condition: condMatch[1].trim(),
        sourceFile,
      });
    } catch (err) {
      errors.push(`${ruleName}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return { rules, errors };
}

function evaluateCondition(
  condition: string,
  matchedMap: Map<string, boolean>,
  buf: Buffer
): boolean {
  const matchedCount = Array.from(matchedMap.values()).filter(Boolean).length;
  const totalCount = matchedMap.size;

  // Check uint16(0) == 0x5A4D (MZ header check)
  let expr = condition.replace(/\buint16\(0\)\s*==\s*0x5[aA]4[dD]\b/g, () => {
    const isMz = buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a;
    return isMz ? 'true' : 'false';
  });

  // Check filesize < N (supports KB / MB)
  expr = expr.replace(/\bfilesize\s*<\s*(\d+)(KB|MB)?\b/gi, (_m, numStr, unit) => {
    let limit = parseInt(numStr, 10);
    if (unit?.toUpperCase() === 'KB') limit *= 1024;
    if (unit?.toUpperCase() === 'MB') limit *= 1024 * 1024;
    return buf.length < limit ? 'true' : 'false';
  });

  expr = expr.replace(/\bany of them\b/gi, () => (matchedCount > 0 ? 'true' : 'false'));
  expr = expr.replace(/\ball of them\b/gi, () =>
    totalCount > 0 && matchedCount === totalCount ? 'true' : 'false'
  );

  // N of ($prefix*) or N of them
  expr = expr.replace(/(\d+)\s+of\s+them/gi, (_m, nStr) =>
    matchedCount >= parseInt(nStr, 10) ? 'true' : 'false'
  );
  expr = expr.replace(/(\d+)\s+of\s+\((\$[A-Za-z0-9_]*)\*\)/gi, (_m, nStr, prefix) => {
    let count = 0;
    for (const [id, ok] of matchedMap.entries()) {
      if (ok && id.startsWith(prefix)) count++;
    }
    return count >= parseInt(nStr, 10) ? 'true' : 'false';
  });

  // Replace individual $var tokens
  expr = expr.replace(/\$[A-Za-z0-9_]+/g, (id) => (matchedMap.get(id) ? 'true' : 'false'));

  // Convert boolean operators
  expr = expr
    .replace(/\band\b/gi, '&&')
    .replace(/\bor\b/gi, '||')
    .replace(/\bnot\b/gi, '!');

  // Safe evaluation: only allow true, false, &&, ||, !, (, ), whitespace
  if (!/^[truefals&|!()\s]+$/.test(expr)) {
    return false;
  }

  try {
    return Boolean(Function(`"use strict"; return (${expr});`)());
  } catch {
    return false;
  }
}

const BUILTIN_YARA_RULES = `
rule EICAR_Test_File {
  meta:
    description = "Detects the standard EICAR antivirus test string"
    category = "test_signature"
    severity = "high"
  strings:
    $eicar = "X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $eicar
}

rule Suspicious_PowerShell_EncodedCommand {
  meta:
    description = "Detects obfuscated or encoded PowerShell execution patterns"
    category = "suspicious_script"
    severity = "medium"
  strings:
    $ps1 = "powershell" nocase
    $enc1 = "-EncodedCommand" nocase
    $enc2 = "-enc " nocase
    $bypass = "-ExecutionPolicy Bypass" nocase
    $hidden = "-WindowStyle Hidden" nocase
    $iex = "Invoke-Expression" nocase
  condition:
    $ps1 and ($enc1 or $enc2 or ($bypass and $hidden) or $iex)
}

rule Suspicious_PE_Process_Injection_APIs {
  meta:
    description = "Detects combinations of Windows APIs commonly associated with process injection"
    category = "pe_behavior_indicators"
    severity = "medium"
  strings:
    $valloc = "VirtualAllocEx" ascii wide
    $wpm = "WriteProcessMemory" ascii wide
    $crt = "CreateRemoteThread" ascii wide
    $nt = "NtUnmapViewOfSection" ascii wide
  condition:
    uint16(0) == 0x5A4D and 2 of ($*)
}

rule Ransomware_ShadowCopy_Deletion_Command {
  meta:
    description = "Detects commands attempting to delete Windows Volume Shadow Copies"
    category = "ransomware_indicators"
    severity = "high"
  strings:
    $vss1 = "vssadmin delete shadows" nocase ascii wide
    $vss2 = "wmic shadowcopy delete" nocase ascii wide
    $bcd = "bcdedit /set {default} recoveryenabled no" nocase ascii wide
    $wbadmin = "wbadmin delete catalog" nocase ascii wide
  condition:
    any of them
}

rule Suspicious_Credential_Access_Strings {
  meta:
    description = "Detects references to LSASS memory dumping or credential store access"
    category = "credential_access"
    severity = "high"
  strings:
    $lsass = "lsass.exe" nocase ascii wide
    $minidump = "MiniDumpWriteDump" ascii wide
    $sekurlsa = "sekurlsa" nocase ascii wide
  condition:
    ($lsass and $minidump) or $sekurlsa
}
`;

export class YaraEngine {
  private rules: CompiledYaraRule[] = [];
  private version = '2026.12.01';

  constructor() {
    const { rules, errors } = parseYaraRuleset(BUILTIN_YARA_RULES, 'builtin_kunalshield.yar', 'general');
    this.rules = rules;
    if (errors.length > 0) {
      logger.warn('YaraEngine', 'Errors parsing built-in YARA rules', { errors });
    }
  }

  public loadRuleset(content: string, sourceFile: string, category = 'custom'): { loaded: number; errors: string[] } {
    const { rules, errors } = parseYaraRuleset(content, sourceFile, category);
    if (rules.length > 0) {
      this.rules.push(...rules);
    }
    return { loaded: rules.length, errors };
  }

  public scanBuffer(buffer: Buffer): YaraMatchResult[] {
    const matches: YaraMatchResult[] = [];
    for (const rule of this.rules) {
      const matchedMap = new Map<string, boolean>();
      const matchedStrings: string[] = [];

      for (const s of rule.strings) {
        const hit = s.matcher(buffer);
        matchedMap.set(s.id, hit);
        if (hit) matchedStrings.push(s.id);
      }

      if (evaluateCondition(rule.condition, matchedMap, buffer)) {
        matches.push({
          ruleName: rule.name,
          category: rule.category,
          description: rule.meta.description || `Matched YARA rule ${rule.name}`,
          severity: rule.meta.severity || 'medium',
          matchedStrings,
          sourceFile: rule.sourceFile,
        });
      }
    }
    return matches;
  }

  public getInfo(): { version: string; ruleCount: number; categories: string[] } {
    const categories = Array.from(new Set(this.rules.map((r) => r.category)));
    return {
      version: this.version,
      ruleCount: this.rules.length,
      categories,
    };
  }

  public listRules(): Array<{
    name: string;
    category: string;
    description: string;
    severity: Severity;
    sourceFile: string;
  }> {
    return this.rules.map((r) => ({
      name: r.name,
      category: r.category,
      description: r.meta.description || '',
      severity: r.meta.severity || 'medium',
      sourceFile: r.sourceFile,
    }));
  }
}

export const yaraEngine = new YaraEngine();
