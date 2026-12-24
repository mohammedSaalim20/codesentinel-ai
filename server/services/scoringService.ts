import {
  ConfidenceLevel,
  HealthScores,
  SeverityLevel,
  UnifiedFinding,
} from '../../shared/types.ts';

const SEVERITY_WEIGHT: Record<SeverityLevel, number> = {
  Critical: 18,
  High: 10,
  Medium: 5,
  Low: 2,
  Informational: 0.5,
};

const CONFIDENCE_MULT: Record<ConfidenceLevel, number> = {
  High: 1.0,
  Medium: 0.75,
  Low: 0.45,
};

const CATEGORY_BLAST_MULT: Record<UnifiedFinding['category'], number> = {
  Secrets: 1.25,
  Security: 1.2,
  Dependency: 1.05,
  Performance: 0.9,
  'Code Quality': 0.75,
};

export function computePriorityScore(finding: UnifiedFinding): number {
  const baseMap: Record<SeverityLevel, number> = {
    Critical: 90,
    High: 72,
    Medium: 50,
    Low: 28,
    Informational: 12,
  };
  const confAdj = finding.confidence === 'High' ? 8 : finding.confidence === 'Medium' ? 2 : -8;
  const blast = CATEGORY_BLAST_MULT[finding.category] || 1.0;
  const raw = Math.round((baseMap[finding.severity] + confAdj) * blast);
  return Math.max(5, Math.min(100, raw));
}

export function calculateDeterministicScores(findings: UnifiedFinding[]): HealthScores {
  for (const f of findings) {
    f.priorityScore = computePriorityScore(f);
  }

  const active = findings.filter(
    (f) => f.status !== 'Fixed' && f.status !== 'False Positive' && f.status !== 'Accepted Risk',
  );

  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let infoCount = 0;

  let securityPenalty = 0;
  let reliabilityPenalty = 0;
  let performancePenalty = 0;
  let dependencyPenalty = 0;

  for (const f of active) {
    if (f.severity === 'Critical') criticalCount++;
    else if (f.severity === 'High') highCount++;
    else if (f.severity === 'Medium') mediumCount++;
    else if (f.severity === 'Low') lowCount++;
    else infoCount++;

    const penalty = SEVERITY_WEIGHT[f.severity] * CONFIDENCE_MULT[f.confidence];
    if (f.category === 'Security' || f.category === 'Secrets') {
      securityPenalty += penalty;
    } else if (f.category === 'Code Quality') {
      reliabilityPenalty += penalty;
    } else if (f.category === 'Performance') {
      performancePenalty += penalty;
    } else if (f.category === 'Dependency') {
      dependencyPenalty += penalty;
    }
  }

  const clampScore = (penalty: number) => Math.max(0, Math.min(100, Math.round(100 - penalty)));

  const securityScore = clampScore(securityPenalty);
  const reliabilityScore = clampScore(reliabilityPenalty);
  const performanceScore = clampScore(performancePenalty);
  const dependencyScore = clampScore(dependencyPenalty);

  const overallScore = Math.round(
    securityScore * 0.35 +
      dependencyScore * 0.25 +
      reliabilityScore * 0.2 +
      performanceScore * 0.2,
  );

  return {
    overallScore,
    securityScore,
    reliabilityScore,
    performanceScore,
    dependencyScore,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    infoCount,
    methodologyNote:
      'Deterministic weighted rubric: Overall = 35% Security + 25% Dependency + 20% Reliability + 20% Performance. Penalties scale by severity (18/10/5/2/0.5) x confidence (1.0/0.75/0.45). Fixed, Accepted Risk, and False Positive items are excluded.',
  };
}
