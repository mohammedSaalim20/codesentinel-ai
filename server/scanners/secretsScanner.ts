import { RepoFile, SeverityLevel, UnifiedFinding } from '../../shared/types.ts';
import { createFingerprint, redactSecretsInText } from '../security.ts';

interface SecretPattern {
  id: string;
  title: string;
  severity: SeverityLevel;
  regex: RegExp;
  remediation: string;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: 'SECRET-AWS-ACCESS-KEY',
    title: 'Hardcoded AWS Access Key ID Detected',
    severity: 'Critical',
    regex: /\bAKIA[0-9A-Z]{16}\b/,
    remediation: 'Revoke the IAM key immediately, rotate credentials, and use IAM roles or environment-injected secrets.',
  },
  {
    id: 'SECRET-GITHUB-PAT',
    title: 'Hardcoded GitHub Personal Access Token',
    severity: 'Critical',
    regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
    remediation: 'Revoke the exposed token in GitHub Settings, scrub git history, and inject via CI/runtime secrets.',
  },
  {
    id: 'SECRET-STRIPE-KEY',
    title: 'Hardcoded Stripe Secret API Key',
    severity: 'Critical',
    regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/,
    remediation: 'Rotate the Stripe key in the Stripe Dashboard and load it strictly from process.env on the server.',
  },
  {
    id: 'SECRET-PRIVATE-KEY',
    title: 'Embedded PEM Private Key Material',
    severity: 'Critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
    remediation: 'Remove private keys from source control and mount certificates via a secret manager or KMS.',
  },
  {
    id: 'SECRET-DB-URI-CREDS',
    title: 'Database Connection URI with Embedded Password',
    severity: 'Critical',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^/\s:@]+:[^/\s@]{4,}@[^\s'"]+/i,
    remediation: 'Move the connection string into server-side environment variables and rotate the database password.',
  },
  {
    id: 'SECRET-HARDCODED-SIGNING',
    title: 'Hardcoded Signing Secret, API Key, or Password Literal',
    severity: 'High',
    regex: /\b(?:JWT_SECRET|API_SECRET|SECRET_KEY|AUTH_TOKEN|DB_PASSWORD|MASTER_KEY)\s*=\s*['"][^'"]{10,}['"]/i,
    remediation: 'Replace literal secrets with environment variable lookups (os.environ / process.env) and rotate the exposed secret.',
  },
];

export function runSecretsScanner(
  files: RepoFile[],
  ctx: { repoId: string; repoFullName: string; scanId: string; branch: string; commitSha: string },
): UnifiedFinding[] {
  const findings: UnifiedFinding[] = [];

  for (const file of files) {
    if (file.path.endsWith('.md') || file.path.endsWith('.example')) continue;
    const lines = file.content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim()) continue;
      if (line.includes('process.env') || line.includes('os.environ') || line.includes('os.getenv')) {
        continue;
      }

      for (const pattern of SECRET_PATTERNS) {
        if (pattern.regex.test(line)) {
          const start = Math.max(0, i - 1);
          const end = Math.min(lines.length - 1, i + 1);
          const snippet = lines
            .slice(start, end + 1)
            .map((l, idx) => `${start + idx + 1} | ${redactSecretsInText(l)}`)
            .join('\n');

          const fingerprint = createFingerprint([ctx.repoId, pattern.id, file.path, String(i + 1)]);
          findings.push({
            id: `fnd_${fingerprint.slice(0, 14)}`,
            fingerprint,
            category: 'Secrets',
            title: pattern.title,
            description: `Detected credential or secret literal in ${file.path} at line ${i + 1}. Raw value has been automatically redacted.`,
            severity: pattern.severity,
            confidence: 'High',
            status: 'Open',
            repoId: ctx.repoId,
            repoFullName: ctx.repoFullName,
            scanId: ctx.scanId,
            branch: ctx.branch,
            commitSha: ctx.commitSha,
            filePath: file.path,
            startLine: start + 1,
            endLine: end + 1,
            codeSnippet: snippet,
            detectionMethod: 'static',
            scannerName: 'CodeSentinel-Secrets (Gitleaks Patterns)',
            vulnerabilityId: pattern.id,
            potentialImpact: 'Exposed credentials in source code can be harvested by anyone with repository access, enabling unauthorized cloud, payment, or database takeover.',
            recommendedSolution: pattern.remediation,
            suggestedCode: 'const secret = process.env.APP_SECRET;\nif (!secret) throw new Error("Missing required APP_SECRET environment variable");',
            referenceUrl: 'https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password',
            priorityScore: 0,
          });
          break;
        }
      }
    }
  }

  return findings;
}
