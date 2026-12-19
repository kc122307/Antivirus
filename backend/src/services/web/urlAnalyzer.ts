import { Severity } from '../../models/types';

export interface UrlAnalysisResult {
  url: string;
  normalizedHost: string;
  protocol: string;
  riskScore: number;
  severity: Severity;
  indicators: string[];
  recommendation: string;
  limitationNote: string;
}

const SUSPICIOUS_TLDS = new Set([
  '.xyz',
  '.top',
  '.click',
  '.gq',
  '.tk',
  '.ml',
  '.cf',
  '.ga',
  '.zip',
  '.mov',
  '.work',
  '.support',
]);

const PHISHING_KEYWORDS = [
  'login',
  'verify',
  'update-account',
  'secure-billing',
  'wallet-connect',
  'microsoft-support',
  'paypal',
  'signin',
  'confirm-identity',
  'password-reset',
];

const LOCAL_MALICIOUS_DOMAINS = new Set([
  'malware.testing.google.test',
  'amtso.org',
  'phishing.testing.kunalshield.local',
]);

export function analyzeUrlSafety(rawUrl: string): UrlAnalysisResult {
  let parsed: URL;
  try {
    const withScheme = /^https?:\/\//i.test(rawUrl.trim())
      ? rawUrl.trim()
      : `http://${rawUrl.trim()}`;
    parsed = new URL(withScheme);
  } catch {
    throw new Error('Invalid URL format');
  }

  const host = parsed.hostname.toLowerCase();
  const fullLower = parsed.href.toLowerCase();
  const indicators: string[] = [];
  let riskScore = 0;

  if (LOCAL_MALICIOUS_DOMAINS.has(host)) {
    riskScore += 80;
    indicators.push(`Matched local test/malicious domain list: ${host}`);
  }

  if (parsed.protocol === 'http:') {
    riskScore += 15;
    indicators.push('Uses unencrypted HTTP instead of HTTPS.');
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    riskScore += 35;
    indicators.push('URL targets a raw IPv4 address instead of a registered domain.');
  }

  if (host.includes('xn--')) {
    riskScore += 35;
    indicators.push('Punycode (xn--) domain detected — potential IDN homograph spoofing.');
  }

  if (parsed.username || parsed.href.includes('@')) {
    riskScore += 35;
    indicators.push('Contains "@" credential-masking syntax in URL.');
  }

  const dotCount = host.split('.').length - 1;
  if (dotCount >= 4) {
    riskScore += 20;
    indicators.push(`Excessive subdomains (${dotCount} dots) commonly used to obscure destination.`);
  }

  for (const tld of SUSPICIOUS_TLDS) {
    if (host.endsWith(tld)) {
      riskScore += 20;
      indicators.push(`Uses high-abuse TLD "${tld}".`);
      break;
    }
  }

  const matchedKw = PHISHING_KEYWORDS.filter((kw) => fullLower.includes(kw));
  if (matchedKw.length >= 2 || (matchedKw.length === 1 && riskScore >= 20)) {
    riskScore += 25;
    indicators.push(`Contains credential/phishing-themed keywords: ${matchedKw.join(', ')}.`);
  }

  const capped = Math.min(100, riskScore);
  let severity: Severity = 'clean';
  if (capped >= 75) severity = 'high';
  else if (capped >= 40) severity = 'medium';
  else if (capped >= 15) severity = 'low';

  const recommendation =
    severity === 'high'
      ? 'Avoid opening this URL or entering any credentials.'
      : severity === 'medium'
      ? 'Verify the domain carefully before interacting with this link.'
      : severity === 'low'
      ? 'Prefer HTTPS and verify site identity before signing in.'
      : 'No suspicious lexical or local blocklist indicators found.';

  return {
    url: parsed.href,
    normalizedHost: host,
    protocol: parsed.protocol,
    riskScore: capped,
    severity,
    indicators:
      indicators.length > 0
        ? indicators
        : ['No suspicious URL structure or local blocklist match detected.'],
    recommendation,
    limitationNote:
      'On-demand URL analysis runs locally using lexical/phishing heuristics and a local test list. Automatic real-time browser blocking requires a dedicated browser extension.',
  };
}
