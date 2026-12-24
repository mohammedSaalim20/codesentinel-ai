export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type ConfidenceLevel = 'High' | 'Medium' | 'Low';
export type FindingCategory = 'Security' | 'Secrets' | 'Code Quality' | 'Performance' | 'Dependency';
export type FindingStatus = 'Open' | 'In Progress' | 'Fixed' | 'Accepted Risk' | 'False Positive';
export type DetectionMethod = 'static' | 'ai-inferred' | 'runtime-measured' | 'osv-advisory';
export type ScanMode = 'full' | 'incremental' | 'pr' | 'ci-push';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export interface IngestTokenMeta {
  id: string;
  label: string;
  prefix: string;
  repoScope: string;
  createdAt: string;
  lastUsedAt?: string;
  ownerUid?: string;
}

export interface RepositoryInfo {
  id: string;
  name: string;
  owner: string;
  fullName: string;
  url: string;
  provider: 'github' | 'gitlab' | 'bitbucket' | 'fixture';
  defaultBranch: string;
  selectedBranch: string;
  latestCommitSha: string;
  fileCount: number;
  sizeKb: number;
  languages: string[];
  isPrivate: boolean;
  lastUpdated: string;
  tokenRef?: string;
  ownerUid?: string;
}

export interface BranchInfo {
  name: string;
  commitSha: string;
  isDefault: boolean;
}

export interface RepoFile {
  path: string;
  content: string;
  size: number;
  language: string;
}

export interface DependencyInfo {
  name: string;
  version: string;
  ecosystem: 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'Maven';
  manifestFile: string;
  isVulnerable: boolean;
  vulnerabilities: {
    id: string;
    summary: string;
    severity: SeverityLevel;
    fixedVersion: string;
    advisoryUrl: string;
    source: string;
  }[];
  recommendedUpgrade: string;
}

export interface UnifiedFinding {
  id: string;
  fingerprint: string;
  category: FindingCategory;
  title: string;
  description: string;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  status: FindingStatus;
  repoId: string;
  repoFullName: string;
  scanId: string;
  branch: string;
  commitSha: string;
  filePath: string;
  startLine: number;
  endLine: number;
  codeSnippet: string;
  detectionMethod: DetectionMethod;
  scannerName: string;
  vulnerabilityId: string;
  potentialImpact: string;
  recommendedSolution: string;
  suggestedCode: string;
  referenceUrl: string;
  priorityScore: number;
  aiVerification?: 'confirmed' | 'potential_risk' | 'recommendation';
  cascadingFailureRisk?: string;
  createdAt?: string;
  ownerUid?: string;
}

export interface HealthScores {
  overallScore: number;
  securityScore: number;
  reliabilityScore: number;
  performanceScore: number;
  dependencyScore: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  methodologyNote: string;
}

export interface ScanStageState {
  stageNumber: number;
  name: string;
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped';
  detail?: string;
  durationMs?: number;
}

export interface FileMetric {
  filePath: string;
  language: string;
  linesOfCode: number;
  cyclomaticComplexity: number;
  securityIssues: number;
  qualityIssues: number;
  performanceIssues: number;
  totalIssues: number;
}

export interface ArchFunctionNode {
  id: string;
  fileId: string;
  filePath: string;
  name: string;
  kind: 'function' | 'async-function' | 'method' | 'class' | 'route' | 'component' | 'hook';
  signature: string;
  startLine: number;
  endLine: number;
  isExported: boolean;
  routePath?: string;
  issueCount: number;
}

export interface ArchFileNode {
  id: string;
  path: string;
  name: string;
  directory: string;
  language: string;
  layer: 'entry' | 'api' | 'service' | 'ui' | 'data' | 'config' | 'utility' | 'external';
  linesOfCode: number;
  functionCount: number;
  importCount: number;
  dependentCount: number;
  issueCount: number;
  highestSeverity?: SeverityLevel;
  functions: ArchFunctionNode[];
}

export interface ArchFileEdge {
  id: string;
  sourceId: string;
  targetId: string;
  kind: 'import' | 'require' | 'http-call' | 'manifest' | 'config';
  symbols: string[];
  label: string;
  line: number;
  isExternal: boolean;
}

export interface ArchCallEdge {
  id: string;
  sourceId: string;
  targetId: string;
  sourceFileId: string;
  targetFileId: string;
  kind: 'call' | 'async-call' | 'cross-file' | 'route-handler';
  line: number;
  label: string;
}

export interface ArchTreeNode {
  id: string;
  name: string;
  path: string;
  type: 'folder' | 'file';
  language?: string;
  layer?: ArchFileNode['layer'];
  linesOfCode?: number;
  functionCount?: number;
  inboundCount?: number;
  outboundCount?: number;
  issueCount?: number;
  children?: ArchTreeNode[];
}

export interface ArchSuggestion {
  id: string;
  title: string;
  category: 'Code Structure' | 'Architecture' | 'Workflow' | 'Security Hygiene' | 'Performance' | 'Testing';
  priority: 'High' | 'Medium' | 'Low';
  effort: 'Low' | 'Medium' | 'High';
  evidence: string;
  whyItMatters: string;
  recommendation: string;
  actionSteps: string[];
  targetFileIds: string[];
  targetFilePaths: string[];
  targetFunctionIds: string[];
}

export interface ArchitectureGraph {
  generatedAt: string;
  totalFiles: number;
  totalFolders: number;
  totalFunctions: number;
  totalFileEdges: number;
  totalCallEdges: number;
  externalPackages: string[];
  files: ArchFileNode[];
  fileEdges: ArchFileEdge[];
  functions: ArchFunctionNode[];
  callEdges: ArchCallEdge[];
  tree: ArchTreeNode[];
  suggestions?: ArchSuggestion[];
  summaryNote: string;
}

export interface ScanJobResult {
  id: string;
  repoId: string;
  repoFullName: string;
  branch: string;
  commitSha: string;
  scanMode: ScanMode;
  prNumber?: number;
  baseCommitSha?: string;
  aiEnabled: boolean;
  status: ScanStatus;
  progress: number;
  currentStage: string;
  stages: ScanStageState[];
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  filesScanned: number;
  error?: string;
  failedStage?: string;
  scores: HealthScores;
  findings: UnifiedFinding[];
  dependencies: DependencyInfo[];
  fileMetrics: FileMetric[];
  architecture?: ArchitectureGraph;
  ownerUid?: string;
}

export interface DocumentAuditResult {
  id: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  summary: string;
  riskCount: number;
  extractedControls: string[];
  structuredFindings: {
    area: string;
    severity: SeverityLevel;
    observation: string;
    recommendation: string;
  }[];
  analyzedAt: string;
  ownerUid?: string;
}

export interface SemanticMatchItem {
  id: string;
  type: 'finding' | 'file' | 'document';
  title: string;
  subtitle: string;
  snippet: string;
  similarity: number;
  severity?: SeverityLevel;
  filePath?: string;
}

export interface DeepResearchStep {
  type: string;
  text: string;
  urls?: { title: string; url: string }[];
}

export interface DeepResearchStatus {
  interactionId: string;
  status: 'in_progress' | 'completed' | 'failed';
  steps: DeepResearchStep[];
  fullOutput: string;
  citations: { title: string; url: string }[];
  error?: string;
}

export interface ChatTurn {
  role: 'user' | 'model';
  text: string;
  model?: string;
  timestamp: string;
}
