export type TabId =
  | 'overview'
  | 'topology'
  | 'gnn'
  | 'localization'
  | 'alerts'
  | 'robustness'
  | 'mitigation'
  | 'reports'
  | 'about';

export type AttackMode = 'normal' | 'ddos' | 'low_and_slow' | 'spoofing';

export type SystemLifecycleState =
  | 'Normal'
  | 'Attack Detected'
  | 'Awaiting Approval'
  | 'Mitigating'
  | 'Verified';

export type AlertSeverity = 'Low' | 'Medium' | 'High' | 'Critical';

export type MitigationActionType =
  | 'Monitor'
  | 'Rate-limit'
  | 'Block source'
  | 'Release block';

export type MitigationStatus = 'Pending' | 'Approved' | 'Rejected' | 'Executed' | 'Verified';

export interface Host {
  id: string;
  name: string;
  role: string;
  ip: string;
  mac: string;
  expectedMac: string;
  switchId: string;
  switchPort: number;
  expectedSwitchPort: number;
  trustScore: number; // 0-100
  packetsPerSec: number;
  bytesPerSec: number;
  riskContribution: number; // 0-100
  status: 'normal' | 'suspicious' | 'target' | 'blocked' | 'rate-limited';
  spoofingDetected: boolean;
  spoofingReason?: string;
  x: number;
  y: number;
}

export interface Switch {
  id: string;
  name: string;
  dpid: string;
  role: string;
  activePorts: number;
  packetsPerSec: number;
  bytesPerSec: number;
  trustScore: number;
  riskContribution: number;
  status: 'normal' | 'suspicious';
  x: number;
  y: number;
}

export interface ControllerNode {
  id: string;
  name: string;
  ip: string;
  protocol: string;
  status: 'normal' | 'suspicious';
  flowRulesInstalled: number;
  x: number;
  y: number;
}

export interface NetworkLink {
  id: string;
  source: string;
  target: string;
  kind: 'control' | 'switch-switch' | 'host-switch';
  trafficVolume: number; // normalized 1..100 for stroke thickness
  packetsPerSec: number;
  trustScore: number;
  isAttackPath: boolean;
  isBlocked: boolean;
}

export interface Flow {
  id: string;
  sourceIp: string;
  destIp: string;
  sourceHostId: string;
  destHostId: string;
  switchId: string;
  protocol: 'TCP SYN' | 'UDP' | 'HTTP' | 'ICMP' | 'HTTPS' | 'ARP';
  packetsPerSec: number;
  bytesPerSec: number;
  durationSec: number;
  interArrivalMs: number;
  prediction: 'Normal' | 'DDoS';
  confidence: number; // 0-100
  timestamp: string;
}

export interface FeatureImportance {
  feature: string;
  importance: number; // 0-100
  valueLabel: string;
}

export interface Alert {
  id: string;
  timestamp: string;
  severity: AlertSeverity;
  attackType: string;
  sourceHostId: string;
  sourceIp: string;
  targetHostId: string;
  targetIp: string;
  protocol: string;
  packetsInWindow: number;
  rateMultiplier: number;
  trustScore: number;
  riskScore: number;
  explanation: string;
  featureImportances: FeatureImportance[];
  recommendedAction: MitigationActionType;
  status: 'Active' | 'Pending Approval' | 'Mitigated' | 'Dismissed';
}

export interface RyuFlowRule {
  endpoint: string;
  method: 'POST';
  payload: {
    dpid: number;
    table_id: number;
    priority: number;
    idle_timeout: number;
    hard_timeout: number;
    match: Record<string, string | number>;
    instructions?: Array<Record<string, unknown>>;
    actions?: Array<Record<string, unknown>>;
  };
}

export interface MitigationAction {
  id: string;
  alertId: string;
  createdAt: string;
  updatedAt: string;
  sourceHostId: string;
  sourceIp: string;
  targetIp: string;
  switchId: string;
  switchDpid: number;
  riskScore: number;
  severity: AlertSeverity;
  tier: 'Low' | 'Medium' | 'High';
  recommendedAction: MitigationActionType;
  selectedAction: MitigationActionType;
  status: MitigationStatus;
  ryuRule: RyuFlowRule;
  beforePps: number;
  afterPps: number;
  verifiedAt?: string;
}

export interface TrafficDataPoint {
  time: string;
  packetsPerSec: number;
  bytesPerSec: number;
  riskScore: number;
  targetPps: number;
}

export interface ModelBenchmark {
  model: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  latencyMs: number;
  isProposed?: boolean;
}

export interface RocPoint {
  fpr: number;
  randomForest: number;
  xgboost: number;
  plainGcn: number;
  proposedGnn: number;
}

export interface ConfusionMatrixData {
  trueNegative: number;
  falsePositive: number;
  falseNegative: number;
  truePositive: number;
}

export interface AdversarialTestResult {
  ranAt: string;
  perturbationBudget: string;
  evasionStrategy: string;
  baselineCleanAcc: number;
  baselineAdvAcc: number;
  proposedCleanAcc: number;
  proposedAdvAcc: number;
  evasionBlockedRate: number;
  spoofingCatchRate: number;
}

export interface IncidentRecord {
  id: string;
  startedAt: string;
  resolvedAt?: string;
  attackMode: AttackMode;
  attackLabel: string;
  targetIp: string;
  sourceIps: string[];
  peakRiskScore: number;
  peakPps: number;
  postMitigationPps: number;
  actionTaken: string;
  status: 'Active' | 'Mitigated' | 'Verified';
}

export interface ToastNotification {
  id: string;
  title: string;
  message: string;
  variant: 'safe' | 'danger' | 'neutral';
  timestamp: string;
}

export interface SimulationSnapshot {
  tick: number;
  timestamp: string;
  attackMode: AttackMode;
  lifecycleState: SystemLifecycleState;
  mitigatingTicksRemaining: number;
  riskScore: number;
  totalFlows: number;
  packetsPerSec: number;
  bytesPerSec: number;
  alertsToday: number;
  controller: ControllerNode;
  switches: Switch[];
  hosts: Host[];
  links: NetworkLink[];
  flows: Flow[];
  alerts: Alert[];
  mitigations: MitigationAction[];
  trafficHistory: TrafficDataPoint[];
  incidents: IncidentRecord[];
  attackPaths: string[][];
  targetHostId: string | null;
}

export interface ExperimentMetricMeanStd {
  mean: number | null;
  std: number | null;
  n: number;
}

export interface ExperimentModelResult {
  model: string;
  family: string;
  status: string;
  seeds_evaluated: number[];
  aggregate: Record<string, ExperimentMetricMeanStd>;
  robustness?: Record<
    string,
    {
      f1: ExperimentMetricMeanStd;
      accuracy: ExperimentMetricMeanStd;
      recall: ExperimentMetricMeanStd;
      f1_delta_vs_clean: ExperimentMetricMeanStd;
    }
  >;
}

export interface ExperimentEvaluationSummary {
  stage: string;
  evaluated_at_utc: string;
  input_csv: string;
  seeds: number[];
  data_provenance: {
    measured: number;
    benchmark_derived: number;
    synthetic: number;
    simulated: number;
    contains_synthetic: boolean;
  };
  ml_stack_available: {
    sklearn_pandas_numpy: boolean;
    torch_pyg: boolean;
  };
  models: ExperimentModelResult[];
  skipped_models: Array<{ model: string; reason: string }>;
}

export interface ExperimentRunSummary {
  run_id: string;
  experiment_name: string;
  status: string;
  validation_status: string;
  start_time_utc: string;
  duration_sec: number;
  seed: number;
  topology_id: string;
  dataset_source: string;
  total_records: number;
  data_provenance: Record<string, number>;
  has_evaluation: boolean;
}

export interface ExperimentRunDetail {
  manifest: Record<string, unknown>;
  validation_report: Record<string, unknown> | null;
  evaluation_summary: ExperimentEvaluationSummary | null;
}
