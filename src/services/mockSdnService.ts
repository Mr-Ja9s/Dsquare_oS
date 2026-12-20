/**
 * TopoGuard-SDN — Simulated Data & Traffic Service
 * ============================================================================
 * IMPORTANT: All traffic metrics, GNN inference probabilities, benchmark scores,
 * and Ryu OpenFlow rules generated in this module are SIMULATED for academic
 * demonstration and UI prototyping. No real packets or switches are modified.
 *
 * HOW TO CONNECT A REAL RYU CONTROLLER + PYTORCH GEOMETRIC BACKEND
 * ----------------------------------------------------------------------------
 * 1. Ryu REST API (ryu.app.ofctl_rest):
 *    - Run Ryu with: `ryu-manager ryu.app.simple_switch_13 ryu.app.ofctl_rest`
 *    - Replace `generateFlows()` with:
 *        GET http://<RYU_HOST>:8080/stats/flow/<dpid>
 *    - Replace `buildRyuFlowRule()` execution in Mitigation Center with:
 *        POST http://<RYU_HOST>:8080/stats/flowentry/add   (Block / Rate-limit)
 *        POST http://<RYU_HOST>:8080/stats/flowentry/delete (Release block)
 *    - Replace topology discovery (`INITIAL_SWITCHES` / `INITIAL_HOSTS`) with:
 *        GET http://<RYU_HOST>:8080/v1.0/topology/switches
 *        GET http://<RYU_HOST>:8080/v1.0/topology/links
 *        GET http://<RYU_HOST>:8080/v1.0/topology/hosts
 *
 * 2. PyTorch Geometric (PyG) Inference Endpoint (FastAPI / Flask):
 *    - Serialize live switch/host nodes + flow edge features into a graph payload:
 *        POST http://<GNN_API_HOST>:8000/api/v1/gnn/infer
 *        Body: { nodes: [...], edge_index: [[...], [...]], edge_attr: [...] }
 *    - Map returned `{ risk_score, node_suspicion, flow_predictions,
 *        feature_importances }` directly onto `SimulationSnapshot`.
 *
 * 3. Streaming Updates:
 *    - Replace the `setInterval` simulator tick in `App.tsx` with a WebSocket
 *      or Server-Sent Events (SSE) client subscribed to your backend aggregator.
 * ============================================================================
 */

import {
  AdversarialTestResult,
  Alert,
  AlertSeverity,
  AttackMode,
  ConfusionMatrixData,
  ControllerNode,
  FeatureImportance,
  Flow,
  Host,
  IncidentRecord,
  MitigationAction,
  MitigationActionType,
  ModelBenchmark,
  NetworkLink,
  RocPoint,
  RyuFlowRule,
  SimulationSnapshot,
  Switch,
  TrafficDataPoint,
} from '../types/sdn';

// ---------- Static Simulated Benchmarks (Clearly marked as demo values) ----------

export const SIMULATED_MODEL_BENCHMARKS: ModelBenchmark[] = [
  {
    model: 'Random Forest (Flow-Only)',
    accuracy: 91.4,
    precision: 89.8,
    recall: 88.2,
    f1: 89.0,
    fpr: 4.9,
    latencyMs: 14.2,
  },
  {
    model: 'XGBoost (Tabular Features)',
    accuracy: 93.7,
    precision: 92.4,
    recall: 91.9,
    f1: 92.1,
    fpr: 3.6,
    latencyMs: 11.8,
  },
  {
    model: 'Plain GCN (2-Layer Baseline)',
    accuracy: 95.6,
    precision: 94.9,
    recall: 95.1,
    f1: 95.0,
    fpr: 2.3,
    latencyMs: 18.5,
  },
  {
    model: 'Proposed Robust Topology-Aware GNN',
    accuracy: 98.7,
    precision: 98.4,
    recall: 98.9,
    f1: 98.6,
    fpr: 0.6,
    latencyMs: 9.4,
    isProposed: true,
  },
];

export const SIMULATED_CONFUSION_MATRIX: ConfusionMatrixData = {
  trueNegative: 14820,
  falsePositive: 92,
  falseNegative: 54,
  truePositive: 4834,
};

export const SIMULATED_ROC_CURVE: RocPoint[] = [
  { fpr: 0.0, randomForest: 0.0, xgboost: 0.0, plainGcn: 0.0, proposedGnn: 0.0 },
  { fpr: 0.02, randomForest: 0.62, xgboost: 0.71, plainGcn: 0.81, proposedGnn: 0.94 },
  { fpr: 0.05, randomForest: 0.76, xgboost: 0.83, plainGcn: 0.9, proposedGnn: 0.982 },
  { fpr: 0.1, randomForest: 0.84, xgboost: 0.89, plainGcn: 0.94, proposedGnn: 0.991 },
  { fpr: 0.2, randomForest: 0.9, xgboost: 0.94, plainGcn: 0.968, proposedGnn: 0.995 },
  { fpr: 0.4, randomForest: 0.94, xgboost: 0.965, plainGcn: 0.985, proposedGnn: 0.998 },
  { fpr: 0.7, randomForest: 0.975, xgboost: 0.986, plainGcn: 0.994, proposedGnn: 0.999 },
  { fpr: 1.0, randomForest: 1.0, xgboost: 1.0, plainGcn: 1.0, proposedGnn: 1.0 },
];

export const CLEAN_VS_ADVERSARIAL_COMPARISON = [
  {
    metric: 'Clean Traffic Accuracy',
    baselineGnn: 95.6,
    proposedGnn: 98.7,
  },
  {
    metric: 'Packet-Jitter Evasion',
    baselineGnn: 74.2,
    proposedGnn: 95.4,
  },
  {
    metric: 'Low-Rate Mimicry Attack',
    baselineGnn: 68.9,
    proposedGnn: 93.8,
  },
  {
    metric: 'IP/MAC Spoofing Noise',
    baselineGnn: 71.5,
    proposedGnn: 96.9,
  },
];

// ---------- Deterministic Topology Seeds ----------

export const INITIAL_CONTROLLER: ControllerNode = {
  id: 'c0',
  name: 'Ryu Controller c0',
  ip: '10.0.0.254',
  protocol: 'OpenFlow 1.3',
  status: 'normal',
  flowRulesInstalled: 42,
  x: 460,
  y: 66,
};

export const INITIAL_SWITCHES: Switch[] = [
  {
    id: 's1',
    name: 'Core Switch s1',
    dpid: '0000000000000001',
    role: 'Aggregation Core',
    activePorts: 4,
    packetsPerSec: 1240,
    bytesPerSec: 890000,
    trustScore: 99,
    riskContribution: 2,
    status: 'normal',
    x: 460,
    y: 190,
  },
  {
    id: 's2',
    name: 'Edge Switch s2',
    dpid: '0000000000000002',
    role: 'Access Segment West',
    activePorts: 6,
    packetsPerSec: 690,
    bytesPerSec: 472000,
    trustScore: 98,
    riskContribution: 3,
    status: 'normal',
    x: 245,
    y: 315,
  },
  {
    id: 's3',
    name: 'Edge Switch s3',
    dpid: '0000000000000003',
    role: 'Server & DMZ Segment East',
    activePorts: 6,
    packetsPerSec: 720,
    bytesPerSec: 518000,
    trustScore: 99,
    riskContribution: 2,
    status: 'normal',
    x: 675,
    y: 315,
  },
];

export const INITIAL_HOSTS: Host[] = [
  {
    id: 'h1',
    name: 'h1',
    role: 'App Server',
    ip: '10.0.0.1',
    mac: '00:00:00:00:00:01',
    expectedMac: '00:00:00:00:00:01',
    switchId: 's3',
    switchPort: 1,
    expectedSwitchPort: 1,
    trustScore: 98,
    packetsPerSec: 165,
    bytesPerSec: 128000,
    riskContribution: 3,
    status: 'normal',
    spoofingDetected: false,
    x: 560,
    y: 465,
  },
  {
    id: 'h2',
    name: 'h2',
    role: 'Database Node',
    ip: '10.0.0.2',
    mac: '00:00:00:00:00:02',
    expectedMac: '00:00:00:00:00:02',
    switchId: 's3',
    switchPort: 2,
    expectedSwitchPort: 2,
    trustScore: 99,
    packetsPerSec: 140,
    bytesPerSec: 112000,
    riskContribution: 2,
    status: 'normal',
    spoofingDetected: false,
    x: 640,
    y: 485,
  },
  {
    id: 'h3',
    name: 'h3',
    role: 'Primary Web Server',
    ip: '10.0.0.3',
    mac: '00:00:00:00:00:03',
    expectedMac: '00:00:00:00:00:03',
    switchId: 's3',
    switchPort: 3,
    expectedSwitchPort: 3,
    trustScore: 99,
    packetsPerSec: 210,
    bytesPerSec: 175000,
    riskContribution: 4,
    status: 'normal',
    spoofingDetected: false,
    x: 725,
    y: 485,
  },
  {
    id: 'h4',
    name: 'h4',
    role: 'Workstation West-1',
    ip: '10.0.0.4',
    mac: '00:00:00:00:00:04',
    expectedMac: '00:00:00:00:00:04',
    switchId: 's2',
    switchPort: 1,
    expectedSwitchPort: 1,
    trustScore: 96,
    packetsPerSec: 115,
    bytesPerSec: 84000,
    riskContribution: 4,
    status: 'normal',
    spoofingDetected: false,
    x: 90,
    y: 455,
  },
  {
    id: 'h5',
    name: 'h5',
    role: 'Lab Host West-2',
    ip: '10.0.0.5',
    mac: '00:00:00:00:00:05',
    expectedMac: '00:00:00:00:00:05',
    switchId: 's2',
    switchPort: 2,
    expectedSwitchPort: 2,
    trustScore: 95,
    packetsPerSec: 130,
    bytesPerSec: 91000,
    riskContribution: 5,
    status: 'normal',
    spoofingDetected: false,
    x: 168,
    y: 485,
  },
  {
    id: 'h6',
    name: 'h6',
    role: 'IoT Gateway-1',
    ip: '10.0.0.6',
    mac: '00:00:00:00:00:06',
    expectedMac: '00:00:00:00:00:06',
    switchId: 's2',
    switchPort: 3,
    expectedSwitchPort: 3,
    trustScore: 94,
    packetsPerSec: 108,
    bytesPerSec: 74000,
    riskContribution: 5,
    status: 'normal',
    spoofingDetected: false,
    x: 248,
    y: 495,
  },
  {
    id: 'h7',
    name: 'h7',
    role: 'IoT Gateway-2',
    ip: '10.0.0.7',
    mac: '00:00:00:00:00:07',
    expectedMac: '00:00:00:00:00:07',
    switchId: 's2',
    switchPort: 4,
    expectedSwitchPort: 4,
    trustScore: 95,
    packetsPerSec: 118,
    bytesPerSec: 81000,
    riskContribution: 4,
    status: 'normal',
    spoofingDetected: false,
    x: 328,
    y: 485,
  },
  {
    id: 'h8',
    name: 'h8',
    role: 'Workstation West-3',
    ip: '10.0.0.8',
    mac: '00:00:00:00:00:08',
    expectedMac: '00:00:00:00:00:08',
    switchId: 's2',
    switchPort: 5,
    expectedSwitchPort: 5,
    trustScore: 97,
    packetsPerSec: 122,
    bytesPerSec: 88000,
    riskContribution: 3,
    status: 'normal',
    spoofingDetected: false,
    x: 405,
    y: 455,
  },
  {
    id: 'h9',
    name: 'h9',
    role: 'External Relay East-1',
    ip: '10.0.0.9',
    mac: '00:00:00:00:00:09',
    expectedMac: '00:00:00:00:00:09',
    switchId: 's3',
    switchPort: 4,
    expectedSwitchPort: 4,
    trustScore: 95,
    packetsPerSec: 126,
    bytesPerSec: 94000,
    riskContribution: 4,
    status: 'normal',
    spoofingDetected: false,
    x: 805,
    y: 465,
  },
  {
    id: 'h10',
    name: 'h10',
    role: 'Analytics Client',
    ip: '10.0.0.10',
    mac: '00:00:00:00:00:0a',
    expectedMac: '00:00:00:00:00:0a',
    switchId: 's3',
    switchPort: 5,
    expectedSwitchPort: 5,
    trustScore: 97,
    packetsPerSec: 135,
    bytesPerSec: 98000,
    riskContribution: 3,
    status: 'normal',
    spoofingDetected: false,
    x: 850,
    y: 385,
  },
];

// ---------- Helpers ----------

let alertSeqCounter = 1;
let incidentSeqCounter = 2; // INC-2026-001 is seeded on init
let releaseSeqCounter = 1;

const padSeq = (n: number, width = 4): string => String(n).padStart(width, '0');

const randRange = (min: number, max: number): number =>
  min + Math.random() * (max - min);

const clamp = (val: number, min: number, max: number): number =>
  Math.max(min, Math.min(max, val));

export const formatTimeLabel = (date = new Date()): string =>
  date.toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });

export const getSwitchDpidNumber = (switchId: string): number => {
  if (switchId === 's1') return 1;
  if (switchId === 's2') return 2;
  return 3;
};

export const getPolicyTier = (
  riskScore: number
): { tier: 'Low' | 'Medium' | 'High'; action: MitigationActionType } => {
  if (riskScore >= 70) return { tier: 'High', action: 'Block source' };
  if (riskScore >= 40) return { tier: 'Medium', action: 'Rate-limit' };
  return { tier: 'Low', action: 'Monitor' };
};

export const buildRyuFlowRule = (
  action: MitigationActionType,
  sourceIp: string,
  targetIp: string,
  switchId: string
): RyuFlowRule => {
  const dpid = getSwitchDpidNumber(switchId);

  if (action === 'Block source') {
    return {
      endpoint: '/stats/flowentry/add',
      method: 'POST',
      payload: {
        dpid,
        table_id: 0,
        priority: 40000,
        idle_timeout: 0,
        hard_timeout: 600,
        match: {
          eth_type: 2048,
          ipv4_src: sourceIp,
          ipv4_dst: targetIp,
        },
        actions: [],
      },
    };
  }

  if (action === 'Rate-limit') {
    return {
      endpoint: '/stats/flowentry/add',
      method: 'POST',
      payload: {
        dpid,
        table_id: 0,
        priority: 30000,
        idle_timeout: 120,
        hard_timeout: 300,
        match: {
          eth_type: 2048,
          ipv4_src: sourceIp,
          ipv4_dst: targetIp,
        },
        instructions: [
          { type: 'METER', meter_id: 10 },
          { type: 'APPLY_ACTIONS', actions: [{ type: 'OUTPUT', port: 'NORMAL' }] },
        ],
      },
    };
  }

  if (action === 'Release block') {
    return {
      endpoint: '/stats/flowentry/delete',
      method: 'POST',
      payload: {
        dpid,
        table_id: 0,
        priority: 40000,
        idle_timeout: 0,
        hard_timeout: 0,
        match: {
          eth_type: 2048,
          ipv4_src: sourceIp,
        },
        actions: [],
      },
    };
  }

  // Monitor
  return {
    endpoint: '/stats/flowentry/add',
    method: 'POST',
    payload: {
      dpid,
      table_id: 0,
      priority: 15000,
      idle_timeout: 60,
      hard_timeout: 180,
      match: {
        eth_type: 2048,
        ipv4_src: sourceIp,
        ipv4_dst: targetIp,
      },
      actions: [
        { type: 'OUTPUT', port: 'CONTROLLER', max_len: 128 },
        { type: 'OUTPUT', port: 'NORMAL' },
      ],
    },
  };
};

// Attack source sets per mode
const ATTACK_PROFILES: Record<
  Exclude<AttackMode, 'normal'>,
  {
    label: string;
    sources: string[];
    target: string;
    protocol: Flow['protocol'];
    severity: AlertSeverity;
    baseMultiplier: number;
    featureTemplate: FeatureImportance[];
  }
> = {
  ddos: {
    label: 'Volumetric TCP SYN Flood',
    sources: ['h5', 'h6', 'h7', 'h8', 'h9'],
    target: 'h3',
    protocol: 'TCP SYN',
    severity: 'Critical',
    baseMultiplier: 42,
    featureTemplate: [
      { feature: 'Packet Rate', importance: 94, valueLabel: '850–1,420 pkt/s' },
      { feature: 'Fan-In Count', importance: 88, valueLabel: '5 converging sources' },
      { feature: 'Protocol (TCP SYN)', importance: 81, valueLabel: '96% SYN flags' },
      { feature: 'Byte Rate', importance: 76, valueLabel: '1.1 MB/s burst' },
      { feature: 'Inter-Arrival Time', importance: 71, valueLabel: '0.8 ms (40x tighter)' },
      { feature: 'Flow Duration', importance: 48, valueLabel: '10.2 s sustained' },
    ],
  },
  low_and_slow: {
    label: 'Low-and-Slow HTTP Keep-Alive Exhaustion',
    sources: ['h4', 'h8', 'h10'],
    target: 'h3',
    protocol: 'HTTP',
    severity: 'High',
    baseMultiplier: 6.5,
    featureTemplate: [
      { feature: 'Flow Duration', importance: 95, valueLabel: '148 s incomplete headers' },
      { feature: 'Inter-Arrival Time', importance: 89, valueLabel: '420 ms periodic drip' },
      { feature: 'Fan-In Count', importance: 74, valueLabel: '3 coordinated sockets' },
      { feature: 'Protocol (HTTP)', importance: 68, valueLabel: 'Partial GET / keep-alive' },
      { feature: 'Packet Rate', importance: 44, valueLabel: '240–310 pkt/s' },
      { feature: 'Byte Rate', importance: 32, valueLabel: '62 KB/s stealthy' },
    ],
  },
  spoofing: {
    label: 'IP/MAC Address Spoofing & ARP Poisoning',
    sources: ['h5', 'h9'],
    target: 'h2',
    protocol: 'ARP',
    severity: 'Critical',
    baseMultiplier: 18,
    featureTemplate: [
      { feature: 'Protocol (ARP/IP)', importance: 93, valueLabel: 'Forged MAC binding' },
      { feature: 'Packet Rate', importance: 79, valueLabel: '620 pkt/s spoofed frames' },
      { feature: 'Fan-In Count', importance: 72, valueLabel: 'Port-MAC inconsistency' },
      { feature: 'Inter-Arrival Time', importance: 66, valueLabel: '1.9 ms burst' },
      { feature: 'Byte Rate', importance: 54, valueLabel: '410 KB/s' },
      { feature: 'Flow Duration', importance: 46, valueLabel: '14.5 s' },
    ],
  },
};

// ---------- Initial Snapshot Builder ----------

const buildLinks = (
  hosts: Host[],
  switches: Switch[],
  attackPaths: string[][]
): NetworkLink[] => {
  const attackEdgeSet = new Set<string>();
  attackPaths.forEach((path) => {
    for (let i = 0; i < path.length - 1; i++) {
      attackEdgeSet.add(`${path[i]}-${path[i + 1]}`);
      attackEdgeSet.add(`${path[i + 1]}-${path[i]}`);
    }
  });

  const links: NetworkLink[] = [];

  // Control plane links c0 -> s1, s2, s3
  switches.forEach((sw) => {
    links.push({
      id: `c0-${sw.id}`,
      source: 'c0',
      target: sw.id,
      kind: 'control',
      trafficVolume: 18,
      packetsPerSec: Math.round(45 + randRange(0, 15)),
      trustScore: 100,
      isAttackPath: false,
      isBlocked: false,
    });
  });

  // Switch-switch backbone links
  const swPairs: Array<[string, string]> = [
    ['s1', 's2'],
    ['s1', 's3'],
    ['s2', 's3'],
  ];

  swPairs.forEach(([a, b]) => {
    const isAttack = attackEdgeSet.has(`${a}-${b}`);
    const swA = switches.find((s) => s.id === a);
    const swB = switches.find((s) => s.id === b);
    const combined = ((swA?.packetsPerSec ?? 600) + (swB?.packetsPerSec ?? 600)) / 2;
    links.push({
      id: `${a}-${b}`,
      source: a,
      target: b,
      kind: 'switch-switch',
      trafficVolume: clamp(Math.round(combined / 45), 16, 98),
      packetsPerSec: Math.round(combined),
      trustScore: isAttack ? 48 : 98,
      isAttackPath: isAttack,
      isBlocked: false,
    });
  });

  // Host-switch links
  hosts.forEach((h) => {
    const isAttack =
      h.status !== 'blocked' && attackEdgeSet.has(`${h.id}-${h.switchId}`);
    links.push({
      id: `${h.id}-${h.switchId}`,
      source: h.id,
      target: h.switchId,
      kind: 'host-switch',
      trafficVolume:
        h.status === 'blocked'
          ? 6
          : clamp(Math.round(h.packetsPerSec / 18), 10, 96),
      packetsPerSec: h.status === 'blocked' ? 0 : h.packetsPerSec,
      trustScore: h.trustScore,
      isAttackPath: isAttack,
      isBlocked: h.status === 'blocked',
    });
  });

  return links;
};

const computeAttackPaths = (
  sources: Host[],
  targetHostId: string | null
): string[][] => {
  if (!targetHostId) return [];
  const target = INITIAL_HOSTS.find((h) => h.id === targetHostId);
  if (!target) return [];

  return sources
    .filter((s) => s.status !== 'blocked')
    .map((src) => {
      if (src.switchId === target.switchId) {
        return [src.id, src.switchId, target.id];
      }
      return [src.id, src.switchId, 's1', target.switchId, target.id];
    });
};

const buildFlows = (
  hosts: Host[],
  attackMode: AttackMode,
  targetHostId: string | null,
  nowLabel: string
): Flow[] => {
  const flows: Flow[] = [];
  const target = hosts.find((h) => h.id === targetHostId) ?? hosts[2] ?? hosts[0];
  if (!target) return flows;

  // Generate normal baseline flows
  const baselinePairs: Array<[string, string, Flow['protocol']]> = [
    ['h4', 'h1', 'HTTPS'],
    ['h1', 'h2', 'TCP SYN'],
    ['h10', 'h2', 'HTTPS'],
    ['h6', 'h1', 'HTTP'],
    ['h7', 'h3', 'HTTPS'],
    ['h8', 'h3', 'HTTP'],
    ['h9', 'h1', 'ICMP'],
    ['h5', 'h3', 'HTTPS'],
  ];

  baselinePairs.forEach(([srcId, dstId, proto], idx) => {
    const src = hosts.find((h) => h.id === srcId);
    const dst = hosts.find((h) => h.id === dstId);
    if (!src || !dst) return;
    const isAttackFlow =
      attackMode !== 'normal' &&
      src.status === 'suspicious' &&
      dst.id === target.id;
    if (isAttackFlow) return;

    const pps =
      src.status === 'blocked'
        ? 0
        : Math.round(randRange(42, 138));
    flows.push({
      id: `fl-base-${idx + 1}`,
      sourceIp: src.ip,
      destIp: dst.ip,
      sourceHostId: src.id,
      destHostId: dst.id,
      switchId: src.switchId,
      protocol: proto,
      packetsPerSec: pps,
      bytesPerSec: Math.round(pps * randRange(520, 880)),
      durationSec: Number(randRange(2.1, 24.5).toFixed(1)),
      interArrivalMs: Number(randRange(8.5, 42.0).toFixed(1)),
      prediction: 'Normal',
      confidence: Number(randRange(94.2, 99.4).toFixed(1)),
      timestamp: nowLabel,
    });
  });

  // Add active attack flows for suspicious hosts
  if (attackMode !== 'normal') {
    const profile = ATTACK_PROFILES[attackMode];
    hosts
      .filter((h) => h.status === 'suspicious' || h.status === 'rate-limited')
      .forEach((src, idx) => {
        const damped = src.status === 'rate-limited' ? 0.25 : 1;
        const pps = Math.round(
          (attackMode === 'ddos'
            ? randRange(820, 1480)
            : attackMode === 'low_and_slow'
            ? randRange(210, 340)
            : randRange(490, 760)) * damped
        );
        const bytesPerPacket =
          attackMode === 'low_and_slow' ? 210 : attackMode === 'spoofing' ? 540 : 810;

        flows.push({
          id: `fl-atk-${idx + 1}`,
          sourceIp: src.ip,
          destIp: target.ip,
          sourceHostId: src.id,
          destHostId: target.id,
          switchId: src.switchId,
          protocol: profile.protocol,
          packetsPerSec: pps,
          bytesPerSec: Math.round(pps * bytesPerPacket),
          durationSec:
            attackMode === 'low_and_slow'
              ? Number(randRange(95, 168).toFixed(1))
              : Number(randRange(6.5, 16.4).toFixed(1)),
          interArrivalMs:
            attackMode === 'low_and_slow'
              ? Number(randRange(340, 490).toFixed(1))
              : Number(randRange(0.6, 2.2).toFixed(1)),
          prediction: src.status === 'rate-limited' ? 'Normal' : 'DDoS',
          confidence:
            src.status === 'rate-limited'
              ? Number(randRange(76.0, 84.5).toFixed(1))
              : Number(randRange(95.4, 99.6).toFixed(1)),
          timestamp: nowLabel,
        });
      });
  }

  return flows;
};

export const createInitialSnapshot = (): SimulationSnapshot => {
  const now = new Date();
  const history: TrafficDataPoint[] = [];

  for (let i = 19; i >= 0; i--) {
    const t = new Date(now.getTime() - i * 1500);
    const pps = Math.round(randRange(1180, 1420));
    history.push({
      time: formatTimeLabel(t),
      packetsPerSec: pps,
      bytesPerSec: Math.round(pps * randRange(680, 760)),
      riskScore: Math.round(randRange(8, 16)),
      targetPps: Math.round(randRange(180, 235)),
    });
  }

  const hosts = INITIAL_HOSTS.map((h) => ({ ...h }));
  const switches = INITIAL_SWITCHES.map((s) => ({ ...s }));
  const links = buildLinks(hosts, switches, []);
  const nowLabel = formatTimeLabel(now);
  const flows = buildFlows(hosts, 'normal', null, nowLabel);

  // Seed one historical resolved incident so Reports tab is immediately informative
  const seedIncident: IncidentRecord = {
    id: 'INC-2026-001',
    startedAt: formatTimeLabel(new Date(now.getTime() - 18 * 60 * 1000)),
    resolvedAt: formatTimeLabel(new Date(now.getTime() - 16 * 60 * 1000)),
    attackMode: 'ddos',
    attackLabel: 'Baseline Verification Drill (UDP Burst)',
    targetIp: '10.0.0.3',
    sourceIps: ['10.0.0.6', '10.0.0.7'],
    peakRiskScore: 84,
    peakPps: 5420,
    postMitigationPps: 1290,
    actionTaken: 'Block source (OpenFlow Drop Rule)',
    status: 'Verified',
  };

  return {
    tick: 1,
    timestamp: nowLabel,
    attackMode: 'normal',
    lifecycleState: 'Normal',
    mitigatingTicksRemaining: 0,
    riskScore: 12,
    totalFlows: flows.length,
    packetsPerSec: history[history.length - 1].packetsPerSec,
    bytesPerSec: history[history.length - 1].bytesPerSec,
    alertsToday: 1,
    controller: { ...INITIAL_CONTROLLER },
    switches,
    hosts,
    links,
    flows,
    alerts: [],
    mitigations: [],
    trafficHistory: history,
    incidents: [seedIncident],
    attackPaths: [],
    targetHostId: null,
  };
};

// ---------- Launch Attack Scenario ----------

export const startAttackScenario = (
  prev: SimulationSnapshot,
  mode: AttackMode
): { snapshot: SimulationSnapshot; newAlert: Alert | null } => {
  if (mode === 'normal') {
    return {
      snapshot: resetSimulation(prev),
      newAlert: null,
    };
  }

  const nowLabel = formatTimeLabel();
  const profile = ATTACK_PROFILES[mode];
  const targetHost = INITIAL_HOSTS.find((h) => h.id === profile.target)!;

  const updatedHosts: Host[] = prev.hosts.map((h) => {
    const isSource = profile.sources.includes(h.id);
    const isTarget = h.id === profile.target;

    if (isSource) {
      const isSpoof = mode === 'spoofing';
      const pps =
        mode === 'ddos'
          ? Math.round(randRange(880, 1420))
          : mode === 'low_and_slow'
          ? Math.round(randRange(235, 325))
          : Math.round(randRange(520, 740));
      return {
        ...h,
        status: 'suspicious',
        packetsPerSec: pps,
        bytesPerSec: Math.round(pps * (mode === 'low_and_slow' ? 230 : 790)),
        trustScore: isSpoof
          ? Math.round(randRange(12, 24))
          : mode === 'ddos'
          ? Math.round(randRange(18, 34))
          : Math.round(randRange(32, 48)),
        riskContribution: Math.round(randRange(76, 96)),
        spoofingDetected: isSpoof,
        mac: isSpoof ? '00:00:00:00:00:02' : h.expectedMac,
        switchPort: isSpoof ? h.expectedSwitchPort + 3 : h.expectedSwitchPort,
        spoofingReason: isSpoof
          ? `Observed MAC 00:00:00:00:00:02 on ${h.switchId}:port-${h.expectedSwitchPort + 3} conflicts with bound IP-MAC table (${h.expectedMac} on port-${h.expectedSwitchPort}).`
          : undefined,
      };
    }

    if (isTarget) {
      const incoming =
        mode === 'ddos'
          ? Math.round(randRange(4600, 6200))
          : mode === 'low_and_slow'
          ? Math.round(randRange(890, 1240))
          : Math.round(randRange(1450, 2100));
      return {
        ...h,
        status: 'target',
        packetsPerSec: incoming,
        bytesPerSec: Math.round(incoming * 740),
        trustScore: 98,
        riskContribution: 12,
        spoofingDetected: false,
        mac: h.expectedMac,
        switchPort: h.expectedSwitchPort,
        spoofingReason: undefined,
      };
    }

    return {
      ...h,
      status: h.status === 'blocked' ? 'blocked' : 'normal',
      spoofingDetected: false,
      mac: h.expectedMac,
      switchPort: h.expectedSwitchPort,
      spoofingReason: undefined,
    };
  });

  const suspiciousHosts = updatedHosts.filter((h) => h.status === 'suspicious');
  const attackPaths = computeAttackPaths(suspiciousHosts, profile.target);

  const updatedSwitches: Switch[] = prev.switches.map((sw) => {
    const onAttackPath = attackPaths.some((p) => p.includes(sw.id));
    const swPps = onAttackPath
      ? Math.round(
          mode === 'ddos'
            ? randRange(4200, 6800)
            : mode === 'low_and_slow'
            ? randRange(1350, 1980)
            : randRange(2100, 3200)
        )
      : Math.round(randRange(650, 920));
    return {
      ...sw,
      status: onAttackPath ? 'suspicious' : 'normal',
      packetsPerSec: swPps,
      bytesPerSec: Math.round(swPps * 720),
      trustScore: onAttackPath ? (mode === 'spoofing' ? 62 : 78) : 98,
      riskContribution: onAttackPath ? Math.round(randRange(58, 84)) : 4,
    };
  });

  const links = buildLinks(updatedHosts, updatedSwitches, attackPaths);
  const flows = buildFlows(updatedHosts, mode, profile.target, nowLabel);

  const peakRisk =
    mode === 'ddos' ? 94 : mode === 'spoofing' ? 91 : 79;

  // Build explainable alerts for each suspicious host (lead host first)
  const createdAlerts: Alert[] = suspiciousHosts.map((src, index) => {
    const packetsInWindow = Math.round(src.packetsPerSec * 10);
    const rateMultiplier =
      mode === 'ddos'
        ? Math.round(randRange(34, 48))
        : mode === 'low_and_slow'
        ? Number(randRange(5.2, 7.8).toFixed(1))
        : Math.round(randRange(14, 22));
    const hostRisk = clamp(
      peakRisk - index * 3 + Math.round(randRange(-2, 2)),
      62,
      98
    );
    const policy = getPolicyTier(hostRisk);
    const alertSeq = padSeq(alertSeqCounter++, 4);
    const alertId = `ALT-${alertSeq}`;

    const explanation =
      mode === 'spoofing'
        ? `Host ${src.ip} (${src.id}) advertised forged MAC 00:00:00:00:00:02 on ${src.switchId}:port-${src.switchPort} targeting ${targetHost.ip}; sent ${packetsInWindow.toLocaleString()} ${profile.protocol} frames in 10 s (${rateMultiplier}x normal); IP-MAC-port trust score critically low (${src.trustScore}/100).`
        : mode === 'low_and_slow'
        ? `Host ${src.ip} (${src.id}) sustained incomplete ${profile.protocol} streams to ${targetHost.ip} for 148 s (${packetsInWindow.toLocaleString()} packets in 10 s; ${rateMultiplier}x baseline); periodic 420 ms inter-arrival pattern matches Slowloris exhaustion; trust score low (${src.trustScore}/100).`
        : `Host ${src.ip} (${src.id}) sent ${packetsInWindow.toLocaleString()} packets in 10 s to ${targetHost.ip}; packet rate is ${rateMultiplier}x normal; protocol ${profile.protocol}; trust score low (${src.trustScore}/100).`;

    return {
      id: alertId,
      timestamp: nowLabel,
      severity: hostRisk >= 85 ? 'Critical' : hostRisk >= 70 ? 'High' : 'Medium',
      attackType: profile.label,
      sourceHostId: src.id,
      sourceIp: src.ip,
      targetHostId: targetHost.id,
      targetIp: targetHost.ip,
      protocol: profile.protocol,
      packetsInWindow,
      rateMultiplier,
      trustScore: src.trustScore,
      riskScore: hostRisk,
      explanation,
      featureImportances: profile.featureTemplate.map((f) => ({
        ...f,
        importance: clamp(f.importance + Math.round(randRange(-4, 3)), 18, 99),
      })),
      recommendedAction: policy.action,
      status: 'Pending Approval',
    };
  });

  // Create corresponding Mitigation Center pending items
  const createdMitigations: MitigationAction[] = createdAlerts.map((alt) => {
    const src = updatedHosts.find((h) => h.id === alt.sourceHostId)!;
    const policy = getPolicyTier(alt.riskScore);
    return {
      id: `MIT-${alt.id.replace('ALT-', '')}`,
      alertId: alt.id,
      createdAt: nowLabel,
      updatedAt: nowLabel,
      sourceHostId: src.id,
      sourceIp: src.ip,
      targetIp: alt.targetIp,
      switchId: src.switchId,
      switchDpid: getSwitchDpidNumber(src.switchId),
      riskScore: alt.riskScore,
      severity: alt.severity,
      tier: policy.tier,
      recommendedAction: policy.action,
      selectedAction: policy.action,
      status: 'Pending',
      ryuRule: buildRyuFlowRule(policy.action, src.ip, alt.targetIp, src.switchId),
      beforePps: src.packetsPerSec,
      afterPps: src.packetsPerSec,
    };
  });

  const totalPps = updatedHosts.reduce((sum, h) => sum + h.packetsPerSec, 0);
  const totalBps = updatedHosts.reduce((sum, h) => sum + h.bytesPerSec, 0);
  const targetPps =
    updatedHosts.find((h) => h.id === profile.target)?.packetsPerSec ?? 220;

  const newIncident: IncidentRecord = {
    id: `INC-2026-${padSeq(incidentSeqCounter++, 3)}`,
    startedAt: nowLabel,
    attackMode: mode,
    attackLabel: profile.label,
    targetIp: targetHost.ip,
    sourceIps: suspiciousHosts.map((h) => h.ip),
    peakRiskScore: peakRisk,
    peakPps: totalPps,
    postMitigationPps: totalPps,
    actionTaken: 'Awaiting Admin Approval',
    status: 'Active',
  };

  return {
    newAlert: createdAlerts[0] ?? null,
    snapshot: {
      ...prev,
      tick: prev.tick + 1,
      timestamp: nowLabel,
      attackMode: mode,
      lifecycleState: 'Attack Detected',
      mitigatingTicksRemaining: 0,
      riskScore: peakRisk,
      totalFlows: flows.length,
      packetsPerSec: totalPps,
      bytesPerSec: totalBps,
      alertsToday: prev.alertsToday + createdAlerts.length,
      controller: { ...prev.controller, status: 'suspicious' },
      switches: updatedSwitches,
      hosts: updatedHosts,
      links,
      flows,
      alerts: [...createdAlerts, ...prev.alerts].slice(0, 30),
      mitigations: [...createdMitigations, ...prev.mitigations].slice(0, 24),
      trafficHistory: [
        ...prev.trafficHistory.slice(-23),
        {
          time: nowLabel,
          packetsPerSec: totalPps,
          bytesPerSec: totalBps,
          riskScore: peakRisk,
          targetPps,
        },
      ],
      incidents: [newIncident, ...prev.incidents].slice(0, 12),
      attackPaths,
      targetHostId: profile.target,
    },
  };
};

// ---------- Live 1.5s Traffic Simulator Tick ----------

export const advanceSimulationTick = (
  prev: SimulationSnapshot
): SimulationSnapshot => {
  const nowLabel = formatTimeLabel();
  let nextLifecycle = prev.lifecycleState;
  let nextMitigatingTicks = prev.mitigatingTicksRemaining;

  // Automatic progression: Attack Detected -> Awaiting Approval after 1 tick
  if (nextLifecycle === 'Attack Detected') {
    nextLifecycle = 'Awaiting Approval';
  } else if (nextLifecycle === 'Mitigating') {
    nextMitigatingTicks = Math.max(0, nextMitigatingTicks - 1);
    if (nextMitigatingTicks === 0) {
      nextLifecycle = 'Verified';
    }
  }

  const activeSuspiciousHosts = prev.hosts.filter(
    (h) => h.status === 'suspicious'
  );
  const hasActiveThreat = activeSuspiciousHosts.length > 0;

  const updatedHosts: Host[] = prev.hosts.map((h) => {
    if (h.status === 'blocked') {
      return {
        ...h,
        packetsPerSec: 0,
        bytesPerSec: 0,
        riskContribution: 0,
      };
    }

    if (h.status === 'rate-limited') {
      const pps = Math.round(randRange(85, 130));
      return {
        ...h,
        packetsPerSec: pps,
        bytesPerSec: Math.round(pps * 540),
        riskContribution: Math.round(randRange(18, 28)),
        trustScore: clamp(h.trustScore + 2, 40, 74),
      };
    }

    if (h.status === 'suspicious') {
      const base =
        prev.attackMode === 'ddos'
          ? randRange(860, 1480)
          : prev.attackMode === 'low_and_slow'
          ? randRange(220, 340)
          : randRange(490, 760);
      const pps = Math.round(base);
      return {
        ...h,
        packetsPerSec: pps,
        bytesPerSec: Math.round(pps * (prev.attackMode === 'low_and_slow' ? 225 : 790)),
        riskContribution: clamp(
          h.riskContribution + Math.round(randRange(-3, 3)),
          68,
          98
        ),
      };
    }

    if (h.status === 'target') {
      if (hasActiveThreat) {
        const incoming = activeSuspiciousHosts.reduce(
          (acc, s) => acc + s.packetsPerSec,
          0
        );
        const pps = Math.round(incoming + randRange(180, 260));
        return {
          ...h,
          packetsPerSec: pps,
          bytesPerSec: Math.round(pps * 735),
        };
      }
      // Threat mitigated: smoothly decay back to baseline
      const baseline = Math.round(randRange(185, 240));
      const decayed =
        nextLifecycle === 'Mitigating'
          ? Math.round(h.packetsPerSec * 0.45 + baseline * 0.55)
          : baseline;
      return {
        ...h,
        status: nextLifecycle === 'Verified' ? 'normal' : 'target',
        packetsPerSec: decayed,
        bytesPerSec: Math.round(decayed * 720),
        riskContribution: 4,
      };
    }

    const normalPps = Math.round(randRange(95, 185));
    return {
      ...h,
      packetsPerSec: normalPps,
      bytesPerSec: Math.round(normalPps * randRange(660, 780)),
      riskContribution: Math.round(randRange(2, 6)),
    };
  });

  const stillSuspicious = updatedHosts.filter((h) => h.status === 'suspicious');
  const attackPaths =
    stillSuspicious.length > 0
      ? computeAttackPaths(stillSuspicious, prev.targetHostId)
      : [];

  const updatedSwitches: Switch[] = prev.switches.map((sw) => {
    const onAttackPath = attackPaths.some((p) => p.includes(sw.id));
    const attachedHostPps = updatedHosts
      .filter((h) => h.switchId === sw.id)
      .reduce((acc, h) => acc + h.packetsPerSec, 0);
    const swPps =
      sw.id === 's1'
        ? Math.round(
            updatedHosts.reduce((acc, h) => acc + h.packetsPerSec, 0) * 0.68
          )
        : Math.round(attachedHostPps + randRange(90, 180));

    return {
      ...sw,
      status: onAttackPath ? 'suspicious' : 'normal',
      packetsPerSec: swPps,
      bytesPerSec: Math.round(swPps * 710),
      trustScore: onAttackPath ? sw.trustScore : 99,
      riskContribution: onAttackPath ? Math.round(randRange(55, 82)) : 3,
    };
  });

  const links = buildLinks(updatedHosts, updatedSwitches, attackPaths);
  const effectiveMode: AttackMode =
    stillSuspicious.length > 0 ? prev.attackMode : 'normal';
  const flows = buildFlows(
    updatedHosts,
    effectiveMode,
    prev.targetHostId,
    nowLabel
  );

  const totalPps = updatedHosts.reduce((sum, h) => sum + h.packetsPerSec, 0);
  const totalBps = updatedHosts.reduce((sum, h) => sum + h.bytesPerSec, 0);
  const targetNode =
    updatedHosts.find((h) => h.id === (prev.targetHostId ?? 'h3')) ??
    updatedHosts[2] ??
    updatedHosts[0];

  let nextRisk = prev.riskScore;
  if (stillSuspicious.length > 0) {
    const avgTopRisk =
      stillSuspicious.reduce((sum, h) => sum + h.riskContribution, 0) /
      stillSuspicious.length;
    nextRisk = clamp(
      Math.round(avgTopRisk + randRange(-2, 3)),
      68,
      98
    );
  } else if (nextLifecycle === 'Mitigating') {
    nextRisk = clamp(Math.round(prev.riskScore * 0.55), 14, 52);
  } else {
    nextRisk = Math.round(randRange(8, 16));
  }

  // Update verified mitigations & incidents when entering Verified state
  let updatedMitigations = prev.mitigations;
  let updatedIncidents = prev.incidents;

  if (prev.lifecycleState === 'Mitigating' && nextLifecycle === 'Verified') {
    updatedMitigations = prev.mitigations.map((m) =>
      m.status === 'Executed'
        ? {
            ...m,
            status: 'Verified',
            afterPps: m.selectedAction === 'Block source' ? 0 : 105,
            verifiedAt: nowLabel,
            updatedAt: nowLabel,
          }
        : m
    );
    updatedIncidents = prev.incidents.map((inc, idx) =>
      idx === 0 && inc.status !== 'Verified'
        ? {
            ...inc,
            status: 'Verified',
            resolvedAt: nowLabel,
            postMitigationPps: totalPps,
          }
        : inc
    );
  }

  return {
    ...prev,
    tick: prev.tick + 1,
    timestamp: nowLabel,
    attackMode: effectiveMode,
    lifecycleState: nextLifecycle,
    mitigatingTicksRemaining: nextMitigatingTicks,
    riskScore: nextRisk,
    totalFlows: flows.length,
    packetsPerSec: totalPps,
    bytesPerSec: totalBps,
    controller: {
      ...prev.controller,
      status: stillSuspicious.length > 0 ? 'suspicious' : 'normal',
    },
    switches: updatedSwitches,
    hosts: updatedHosts,
    links,
    flows,
    mitigations: updatedMitigations,
    incidents: updatedIncidents,
    trafficHistory: [
      ...prev.trafficHistory.slice(-23),
      {
        time: nowLabel,
        packetsPerSec: totalPps,
        bytesPerSec: totalBps,
        riskScore: nextRisk,
        targetPps: targetNode?.packetsPerSec ?? 0,
      },
    ],
    attackPaths,
    targetHostId: stillSuspicious.length > 0 ? prev.targetHostId : null,
  };
};

// ---------- Mitigation Approval / Rejection / Release ----------

export const applyMitigationDecision = (
  prev: SimulationSnapshot,
  mitigationId: string,
  decision: 'approve' | 'reject',
  chosenAction?: MitigationActionType
): SimulationSnapshot => {
  const nowLabel = formatTimeLabel();
  const targetMit = prev.mitigations.find((m) => m.id === mitigationId);
  if (!targetMit) return prev;

  const actionToRun = chosenAction ?? targetMit.selectedAction;

  if (decision === 'reject') {
    const nextMitigations = prev.mitigations.map((m) =>
      m.id === mitigationId
        ? { ...m, status: 'Rejected' as const, updatedAt: nowLabel }
        : m
    );
    const hasRemainingPending = nextMitigations.some((m) => m.status === 'Pending');
    const hasActiveSuspicious = prev.hosts.some((h) => h.status === 'suspicious');
    const nextLifecycle =
      !hasRemainingPending && prev.lifecycleState === 'Awaiting Approval'
        ? hasActiveSuspicious
          ? 'Attack Detected'
          : 'Normal'
        : prev.lifecycleState;

    return {
      ...prev,
      lifecycleState: nextLifecycle,
      mitigations: nextMitigations,
      alerts: prev.alerts.map((a) =>
        a.id === targetMit.alertId ? { ...a, status: 'Dismissed' } : a
      ),
    };
  }

  // Approve and execute simulated Ryu flow rule
  const updatedHosts: Host[] = prev.hosts.map((h) => {
    if (h.id !== targetMit.sourceHostId) return h;
    if (actionToRun === 'Block source') {
      return {
        ...h,
        status: 'blocked',
        packetsPerSec: 0,
        bytesPerSec: 0,
        riskContribution: 0,
        spoofingDetected: false,
      };
    }
    if (actionToRun === 'Rate-limit') {
      return {
        ...h,
        status: 'rate-limited',
        packetsPerSec: 110,
        bytesPerSec: 59400,
        riskContribution: 22,
        spoofingDetected: false,
      };
    }
    if (actionToRun === 'Release block') {
      return {
        ...h,
        status: 'normal',
        packetsPerSec: 120,
        bytesPerSec: 86000,
        riskContribution: 4,
        trustScore: 92,
        spoofingDetected: false,
        mac: h.expectedMac,
        switchPort: h.expectedSwitchPort,
      };
    }
    return h;
  });

  const remainingSuspicious = updatedHosts.filter(
    (h) => h.status === 'suspicious'
  );

  const nextMitigations = prev.mitigations.map((m) =>
    m.id === mitigationId
      ? {
          ...m,
          selectedAction: actionToRun,
          status:
            actionToRun === 'Monitor'
              ? ('Approved' as const)
              : ('Executed' as const),
          ryuRule: buildRyuFlowRule(
            actionToRun,
            m.sourceIp,
            m.targetIp,
            m.switchId
          ),
          afterPps:
            actionToRun === 'Block source'
              ? 0
              : actionToRun === 'Rate-limit'
              ? 110
              : m.beforePps,
          updatedAt: nowLabel,
        }
      : m
  );

  const nextAlerts = prev.alerts.map((a) =>
    a.id === targetMit.alertId
      ? {
          ...a,
          status:
            actionToRun === 'Monitor'
              ? ('Active' as const)
              : ('Mitigated' as const),
        }
      : a
  );

  const nextIncidents = prev.incidents.map((inc, idx) =>
    idx === 0 && inc.status === 'Active'
      ? {
          ...inc,
          actionTaken: `${actionToRun} (${targetMit.sourceIp})`,
          status:
            remainingSuspicious.length === 0
              ? ('Mitigated' as const)
              : ('Active' as const),
        }
      : inc
  );

  const attackPaths =
    remainingSuspicious.length > 0
      ? computeAttackPaths(remainingSuspicious, prev.targetHostId)
      : [];
  const links = buildLinks(updatedHosts, prev.switches, attackPaths);

  return {
    ...prev,
    controller: {
      ...prev.controller,
      flowRulesInstalled: prev.controller.flowRulesInstalled + 1,
    },
    lifecycleState:
      remainingSuspicious.length === 0 && actionToRun !== 'Monitor'
        ? 'Mitigating'
        : prev.lifecycleState,
    mitigatingTicksRemaining:
      remainingSuspicious.length === 0 && actionToRun !== 'Monitor' ? 2 : 0,
    hosts: updatedHosts,
    links,
    attackPaths,
    mitigations: nextMitigations,
    alerts: nextAlerts,
    incidents: nextIncidents,
  };
};

export const approveAllPendingMitigations = (
  prev: SimulationSnapshot,
  actionOverrides?: Record<string, MitigationActionType>
): SimulationSnapshot => {
  const pendingIds = prev.mitigations
    .filter((m) => m.status === 'Pending')
    .map((m) => m.id);
  let state = prev;
  pendingIds.forEach((id) => {
    state = applyMitigationDecision(state, id, 'approve', actionOverrides?.[id]);
  });
  return state;
};

export const releaseBlockedHost = (
  prev: SimulationSnapshot,
  hostId: string
): SimulationSnapshot => {
  const nowLabel = formatTimeLabel();
  const host = prev.hosts.find((h) => h.id === hostId);
  if (!host) return prev;

  const updatedHosts = prev.hosts.map((h) =>
    h.id === hostId
      ? {
          ...h,
          status: 'normal' as const,
          packetsPerSec: 124,
          bytesPerSec: 89000,
          trustScore: 93,
          riskContribution: 4,
          spoofingDetected: false,
          mac: h.expectedMac,
          switchPort: h.expectedSwitchPort,
          spoofingReason: undefined,
        }
      : h
  );

  const releaseAction: MitigationAction = {
    id: `MIT-REL-${padSeq(releaseSeqCounter++, 4)}`,
    alertId: 'MANUAL-RELEASE',
    createdAt: nowLabel,
    updatedAt: nowLabel,
    sourceHostId: host.id,
    sourceIp: host.ip,
    targetIp: '0.0.0.0/0',
    switchId: host.switchId,
    switchDpid: getSwitchDpidNumber(host.switchId),
    riskScore: 10,
    severity: 'Low',
    tier: 'Low',
    recommendedAction: 'Release block',
    selectedAction: 'Release block',
    status: 'Verified',
    ryuRule: buildRyuFlowRule('Release block', host.ip, '0.0.0.0/0', host.switchId),
    beforePps: 0,
    afterPps: 124,
    verifiedAt: nowLabel,
  };

  return {
    ...prev,
    hosts: updatedHosts,
    links: buildLinks(updatedHosts, prev.switches, prev.attackPaths),
    mitigations: [releaseAction, ...prev.mitigations].slice(0, 24),
    controller: {
      ...prev.controller,
      flowRulesInstalled: Math.max(42, prev.controller.flowRulesInstalled - 1),
    },
  };
};

export const resetSimulation = (
  prev?: SimulationSnapshot
): SimulationSnapshot => {
  const fresh = createInitialSnapshot();
  if (!prev) return fresh;
  const resolvedLabel = formatTimeLabel();
  const preservedIncidents: IncidentRecord[] = prev.incidents
    .slice(0, 6)
    .map((inc) =>
      inc.status === 'Active'
        ? {
            ...inc,
            status: 'Mitigated',
            resolvedAt: resolvedLabel,
            actionTaken:
              inc.actionTaken === 'Awaiting Admin Approval'
                ? 'Simulation Reset'
                : inc.actionTaken,
            postMitigationPps: fresh.packetsPerSec,
          }
        : inc
    );
  return {
    ...fresh,
    incidents: preservedIncidents,
    alertsToday: prev.alertsToday,
  };
};

// ---------- Adversarial Self-Test Simulator ----------

export const runAdversarialSelfTest = (): AdversarialTestResult => {
  return {
    ranAt: formatTimeLabel(),
    perturbationBudget: 'L∞ ≤ 0.15 (Timing Jitter + Packet Padding + Header Mimicry)',
    evasionStrategy: 'PGD-Guided Flow Perturbation + Spoofed Edge Injection',
    baselineCleanAcc: 95.6,
    baselineAdvAcc: Number(randRange(68.4, 73.2).toFixed(1)),
    proposedCleanAcc: 98.7,
    proposedAdvAcc: Number(randRange(94.6, 96.4).toFixed(1)),
    evasionBlockedRate: Number(randRange(95.2, 97.4).toFixed(1)),
    spoofingCatchRate: Number(randRange(97.8, 99.2).toFixed(1)),
  };
};

// ---------- Report Export Helper ----------

export const buildReportJsonPayload = (snapshot: SimulationSnapshot) => {
  return {
    project: 'TopoGuard-SDN',
    mode: 'SIMULATION_MODE',
    disclaimer:
      'All metrics, detections, and OpenFlow mitigation rules are generated by a client-side simulation engine.',
    generatedAt: new Date().toISOString(),
    networkSummary: {
      lifecycleState: snapshot.lifecycleState,
      currentRiskScore: snapshot.riskScore,
      totalFlows: snapshot.totalFlows,
      packetsPerSec: snapshot.packetsPerSec,
      bytesPerSec: snapshot.bytesPerSec,
      alertsToday: snapshot.alertsToday,
      blockedHosts: snapshot.hosts
        .filter((h) => h.status === 'blocked')
        .map((h) => ({ id: h.id, ip: h.ip, switchId: h.switchId })),
    },
    incidents: snapshot.incidents,
    recentAlerts: snapshot.alerts.slice(0, 10),
    mitigationActions: snapshot.mitigations.slice(0, 10),
  };
};
