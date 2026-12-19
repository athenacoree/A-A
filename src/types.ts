export type SupportedLanguage = 'python' | 'cpp' | 'nodejs' | 'rust' | 'go' | 'javascript' | 'typescript';

export type ModuleStrategy =
  | 'original'
  | 'code_same_lang'
  | 'dependency_swap'
  | 'language_rewrite';

export type VersionStatus =
  | 'original'
  | 'candidate'
  | 'validated'
  | 'rejected'
  | 'active'
  | 'canary'
  | 'rolled_back';

export type CompatibilityState = 'synced' | 'revalidation_needed' | 'incompatible';

export type OptimizationLayer =
  | 'frontend'
  | 'http'
  | 'cache'
  | 'network'
  | 'dependency'
  | 'code_same_lang'
  | 'cross_language';

export interface LanguageAdapterInfo {
  id: string;
  name: string;
  language: SupportedLanguage;
  available: boolean;
  version: string | null;
  compilerOrRuntime: string;
  command: string;
  capabilities: string[];
  restrictions: string[];
  health: 'ready' | 'missing_toolchain';
}

export interface ContractField {
  name: string;
  type: 'number' | 'number[]' | 'string' | 'string[]' | 'object' | 'boolean';
  description: string;
}

export interface ModuleContract {
  inputs: ContractField[];
  outputs: ContractField[];
  sampleInput: Record<string, unknown>;
  testCases: Array<{
    name: string;
    input: Record<string, unknown>;
    kind: 'standard' | 'edge' | 'fuzz';
  }>;
}

export interface ModuleVersion {
  id: string;
  moduleId: string;
  label: string;
  language: SupportedLanguage;
  strategy: ModuleStrategy;
  sourceCode: string;
  artifactPath: string | null;
  status: VersionStatus;
  trafficPercent: number;
  createdAt: string;
  notes: string;
  aiAssisted: boolean;
}

export interface BenchmarkMetrics {
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  opsPerSec: number;
  peakMemoryKb: number;
  bridgeOverheadMs: number;
  iterations: number;
  errorCount: number;
  totalDurationMs: number;
}

export interface ValidationCaseResult {
  name: string;
  kind: 'standard' | 'edge' | 'fuzz';
  passed: boolean;
  expectedOutput: unknown;
  actualOutput: unknown;
  latencyMs: number;
  error?: string;
}

export interface OptimizationProposal {
  id: string;
  projectId: string;
  moduleId: string;
  moduleName: string;
  layer: OptimizationLayer;
  title: string;
  detectedIssue: string;
  rootCause: string;
  recommendedTarget: string;
  languageScores: Array<{
    language: string;
    totalScore: number;
    available: boolean;
    breakdown: {
      speed: number;
      concurrency: number;
      memory: number;
      compatibility: number;
      maintainability: number;
    };
    reason: string;
  }>;
  conflictGroup: string;
  dependsOnModuleIds: string[];
  expectedImprovement: string;
  risks: string[];
  preserveContract: string;
  candidateVersionId: string | null;
  status: 'pending' | 'preparing' | 'validated' | 'rejected' | 'active' | 'rolled_back';
  validationPassed: boolean | null;
  validationSummary: string | null;
  validationCases: ValidationCaseResult[];
  baselineMetrics: BenchmarkMetrics | null;
  candidateMetrics: BenchmarkMetrics | null;
  createdAt: string;
}

export interface ModuleRecord {
  id: string;
  projectId: string;
  name: string;
  filePath: string;
  entryFunction: string;
  description: string;
  workloadKind: 'cpu_bound' | 'search_lookup' | 'serialization' | 'io_bound';
  primaryLanguage: SupportedLanguage;
  activeVersionId: string;
  canaryVersionId: string | null;
  canaryPercent: number;
  sourceHash: string;
  compatibilityState: CompatibilityState;
  sharedStateKey: string;
  dependsOn: string[];
  contract: ModuleContract;
  versions: ModuleVersion[];
  lastAvgMs: number | null;
  lastP95Ms: number | null;
  lastMemoryKb: number | null;
  callCount: number;
}

export interface DependencyFinding {
  id: string;
  projectId: string;
  manifestFile: string;
  packageName: string;
  currentVersion: string;
  ecosystem: 'python' | 'nodejs' | 'rust' | 'go';
  severity: 'performance' | 'security' | 'both';
  issue: string;
  recommendedAlternative: string;
  estimatedGain: string;
  applied: boolean;
  installStatus?: string | null;
}

export interface TurboLayerState {
  httpPooling: boolean;
  httpCompression: boolean;
  httpCoalescing: boolean;
  cacheEnabled: boolean;
  cacheTtlMs: number;
  cacheMaxMb: number;
  webOptimizerEnabled: boolean;
  networkDnsCache: boolean;
  shieldRateLimit: boolean;
  shieldAntiSsrf: boolean;
  aiOptionalEnabled: boolean;
}

export interface WebAssetAnalysis {
  fileName: string;
  kind: 'html' | 'js' | 'css' | 'image';
  originalBytes: number;
  optimizedBytes: number;
  savingsPercent: number;
  techniques: string[];
  optimizedContent?: string;
}

export interface WebOptimizationReport {
  projectId: string;
  runAt: string;
  totalOriginalBytes: number;
  totalOptimizedBytes: number;
  totalSavingsPercent: number;
  originalRequestCount: number;
  optimizedRequestCount: number;
  originalLoadScoreMs: number;
  optimizedLoadScoreMs: number;
  measurementMode?: 'http_measured' | 'static_assets_only';
  assets: WebAssetAnalysis[];
  applied: boolean;
}

export interface ProjectRecord {
  id: string;
  name: string;
  description: string;
  origin: 'reference' | 'imported_zip' | 'imported_local' | 'imported_files';
  workspacePath: string;
  primaryLanguage: SupportedLanguage;
  detectedLanguages: SupportedLanguage[];
  manifests: string[];
  governanceMode: 'supervised' | 'policy_auto';
  latencyThresholdMs: number;
  minImprovementPercent: number;
  turboState: TurboLayerState;
  languageWeights: LanguageWeights;
  createdAt: string;
  updatedAt: string;
  modules: ModuleRecord[];
  dependencies: DependencyFinding[];
  proposals: OptimizationProposal[];
  webReport: WebOptimizationReport | null;
}

export interface ProfilerSample {
  id: string;
  projectId: string;
  moduleId: string;
  versionId: string;
  language: SupportedLanguage;
  endpoint: string;
  causeCategory: 'code' | 'bridge' | 'cache_hit' | 'http' | 'network' | 'database' | 'frontend';
  totalMs: number;
  computeMs: number;
  bridgeMs: number;
  memoryKb: number;
  payloadBytes: number;
  statusCode: number;
  cacheStatus: 'HIT' | 'MISS' | 'BYPASS';
  compressionRatio: number;
  protocol: string;
  createdAt: string;
}

export interface AuditEntry {
  id: string;
  projectId: string;
  moduleId: string | null;
  actor: string;
  action:
    | 'project_created'
    | 'project_imported'
    | 'profile_run'
    | 'proposal_generated'
    | 'candidate_compiled'
    | 'validation_passed'
    | 'validation_failed'
    | 'benchmark_completed'
    | 'dependency_swapped'
    | 'turbo_layer_updated'
    | 'web_optimized'
    | 'canary_updated'
    | 'version_promoted'
    | 'rollback_executed'
    | 'compatibility_rechecked'
    | 'security_blocked';
  summary: string;
  details: string;
  canRollback: boolean;
  rollbackTargetVersionId?: string | null;
  createdAt: string;
}

export interface CacheStats {
  entries: number;
  usedBytes: number;
  maxBytes: number;
  hits: number;
  misses: number;
  bypassesPrivacy: number;
  hitRatePercent: number;
  recentKeys: Array<{
    key: string;
    layer: 'http' | 'db' | 'static' | 'compute';
    bytes: number;
    hits: number;
    expiresInMs: number;
    privateBypass: boolean;
  }>;
}

export interface NetworkProbeResult {
  target: string;
  allowed: boolean;
  blockedReason?: string;
  dnsMs: number;
  tcpMs: number;
  tlsMs: number | null;
  ttfbMs: number;
  totalMs: number;
  protocol: string;
  statusCode: number | null;
  checkedAt: string;
}

export interface SecurityEvent {
  id: string;
  severity: 'info' | 'warning' | 'blocked';
  category: 'ssrf' | 'rate_limit' | 'input_validation' | 'cache_privacy' | 'sandbox' | 'dependency';
  message: string;
  target: string;
  createdAt: string;
}

export interface SystemOverview {
  adapters: LanguageAdapterInfo[];
  capabilities: {
    brotli: boolean;
    gzip: boolean;
    http2: boolean;
    http2Port?: number | null;
    http3: boolean;
    sqlite: boolean;
    geminiConfigured: boolean;
    sandboxIsolation: string;
    workerPoolActiveCount: number;
  };
  cacheStats: CacheStats;
  securityEvents: SecurityEvent[];
  recentNetworkProbes: NetworkProbeResult[];
}

export interface LanguageWeights {
  speed: number;
  concurrency: number;
  memory: number;
  compatibility: number;
  maintainability: number;
}

export interface WorkspaceFileEntry {
  relativePath: string;
  sizeBytes: number;
  language: string;
}

export interface CodeSecurityFinding {
  id: string;
  filePath: string;
  line: number;
  severity: 'high' | 'medium' | 'low';
  rule: string;
  snippet: string;
  recommendation: string;
}

export interface SqlBenchResult {
  rowCount: number;
  indexed: boolean;
  withoutIndexMs: number;
  withIndexMs: number;
  speedupFactor: number;
  queryPlanBefore: string;
  queryPlanAfter: string;
}

export interface LivePageComparison {
  originalUrl: string;
  optimizedUrl: string;
  originalBytes: number;
  optimizedBytes: number;
  originalTtfbMs: number;
  optimizedTtfbMs: number;
  originalLoadMs?: number;
  optimizedLoadMs?: number;
  originalRequests?: number;
  optimizedRequests?: number;
  savingsPercent: number;
}

export interface ConsoleCommandResult {
  command: string;
  ok: boolean;
  output: string;
  executedAt: string;
}

export interface AuthStatus {
  initialized: boolean;
  authenticated: boolean;
  source: 'env' | 'db' | 'unconfigured';
  bootstrapTokenRequired?: boolean;
  publicSetupLocked?: boolean;
  setupBlockedReason?: string | null;
}
