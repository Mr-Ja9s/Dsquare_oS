import React, { useMemo, useRef, useState } from 'react';
import { ZoomIn, ZoomOut, RotateCcw } from 'lucide-react';
import {
  ControllerNode,
  Host,
  NetworkLink,
  Switch,
} from '../types/sdn';

export type SelectedNodeInfo =
  | { kind: 'host'; data: Host }
  | { kind: 'switch'; data: Switch }
  | { kind: 'controller'; data: ControllerNode };

interface TopologyGraphProps {
  controller: ControllerNode;
  switches: Switch[];
  hosts: Host[];
  links: NetworkLink[];
  attackPaths: string[][];
  selectedNodeId: string | null;
  onSelectNode: (node: SelectedNodeInfo) => void;
  compact?: boolean;
}

interface Point {
  x: number;
  y: number;
}

const VIEWBOX_W = 920;
const VIEWBOX_H = 560;

const hexagonPoints = (cx: number, cy: number, r: number): string => {
  const pts: string[] = [];
  for (let i = 0; i < 6; i++) {
    const angle = (Math.PI / 3) * i - Math.PI / 6;
    pts.push(`${(cx + r * Math.cos(angle)).toFixed(1)},${(cy + r * Math.sin(angle)).toFixed(1)}`);
  }
  return pts.join(' ');
};

export const TopologyGraph: React.FC<TopologyGraphProps> = ({
  controller,
  switches,
  hosts,
  links,
  attackPaths,
  selectedNodeId,
  onSelectNode,
  compact = false,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [zoom, setZoom] = useState(1);
  const [offsets, setOffsets] = useState<Record<string, Point>>({});
  const [draggingId, setDraggingId] = useState<string | null>(null);

  const nodePositions = useMemo(() => {
    const map: Record<string, Point> = {};
    const cOff = offsets[controller.id] ?? { x: 0, y: 0 };
    map[controller.id] = { x: controller.x + cOff.x, y: controller.y + cOff.y };

    switches.forEach((sw) => {
      const off = offsets[sw.id] ?? { x: 0, y: 0 };
      map[sw.id] = { x: sw.x + off.x, y: sw.y + off.y };
    });

    hosts.forEach((h) => {
      const off = offsets[h.id] ?? { x: 0, y: 0 };
      map[h.id] = { x: h.x + off.x, y: h.y + off.y };
    });

    return map;
  }, [controller, switches, hosts, offsets]);

  const toSvgCoords = (clientX: number, clientY: number): Point | null => {
    const svg = svgRef.current;
    if (!svg) return null;
    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const viewW = VIEWBOX_W / zoom;
    const viewH = VIEWBOX_H / zoom;
    const minX = (VIEWBOX_W - viewW) / 2;
    const minY = (VIEWBOX_H - viewH) / 2;
    const x = minX + ((clientX - rect.left) / rect.width) * viewW;
    const y = minY + ((clientY - rect.top) / rect.height) * viewH;
    return { x, y };
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!draggingId) return;
    const pt = toSvgCoords(e.clientX, e.clientY);
    if (!pt) return;

    const clampedX = Math.max(40, Math.min(VIEWBOX_W - 40, pt.x));
    const clampedY = Math.max(40, Math.min(VIEWBOX_H - 40, pt.y));

    let base: Point = { x: 0, y: 0 };
    if (draggingId === controller.id) {
      base = { x: controller.x, y: controller.y };
    } else {
      const sw = switches.find((s) => s.id === draggingId);
      const h = hosts.find((host) => host.id === draggingId);
      if (sw) base = { x: sw.x, y: sw.y };
      else if (h) base = { x: h.x, y: h.y };
    }

    setOffsets((prev) => ({
      ...prev,
      [draggingId]: { x: clampedX - base.x, y: clampedY - base.y },
    }));
  };

  const handlePointerUp = () => {
    if (draggingId) setDraggingId(null);
  };

  const viewW = VIEWBOX_W / zoom;
  const viewH = VIEWBOX_H / zoom;
  const minX = (VIEWBOX_W - viewW) / 2;
  const minY = (VIEWBOX_H - viewH) / 2;

  return (
    <div className="relative w-full overflow-hidden rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A]">
      {/* Top Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1F1F1F] px-5 py-3">
        <div className="flex flex-wrap items-center gap-4 text-xs text-[#B5B5B5]">
          <span className="inline-flex items-center gap-1.5">
            <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
              <polygon
                points="8,1 14,4.5 14,11.5 8,15 2,11.5 2,4.5"
                fill="#145943"
                stroke="#3BB78F"
                strokeWidth="1.2"
              />
            </svg>
            Controller
          </span>
          <span className="inline-flex items-center gap-1.5">
            <svg width="13" height="13" viewBox="0 0 14 14" aria-hidden="true">
              <rect
                x="1.5"
                y="1.5"
                width="11"
                height="11"
                rx="2.5"
                fill="#145943"
                stroke="#3BB78F"
                strokeWidth="1.2"
              />
            </svg>
            Switch
          </span>
          <span className="inline-flex items-center gap-1.5">
            <svg width="13" height="13" viewBox="0 0 14 14" aria-hidden="true">
              <circle
                cx="7"
                cy="7"
                r="5.5"
                fill="#145943"
                stroke="#3BB78F"
                strokeWidth="1.2"
              />
            </svg>
            Host (Safe)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <svg width="13" height="13" viewBox="0 0 14 14" aria-hidden="true">
              <circle
                cx="7"
                cy="7"
                r="5.5"
                fill="#8F162B"
                stroke="#D93852"
                strokeWidth="1.2"
              />
            </svg>
            Attack / Target
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.15).toFixed(2))))}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#242424] bg-[#111111] text-[#B5B5B5] transition-colors hover:border-[#3BB78F] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F]"
            aria-label="Zoom in topology"
            title="Zoom in"
          >
            <ZoomIn className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.8, Number((z - 0.15).toFixed(2))))}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#242424] bg-[#111111] text-[#B5B5B5] transition-colors hover:border-[#3BB78F] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F]"
            aria-label="Zoom out topology"
            title="Zoom out"
          >
            <ZoomOut className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={() => {
              setZoom(1);
              setOffsets({});
            }}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#242424] bg-[#111111] px-2.5 text-xs text-[#B5B5B5] transition-colors hover:border-[#3BB78F] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F] whitespace-nowrap shrink-0"
            title="Reset graph layout"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset View
          </button>
        </div>
      </div>

      {/* SVG Canvas */}
      <div className={`w-full ${compact ? 'h-[380px]' : 'h-[480px] lg:h-[530px]'}`}>
        <svg
          ref={svgRef}
          viewBox={`${minX} ${minY} ${viewW} ${viewH}`}
          className="h-full w-full select-none touch-none"
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerLeave={handlePointerUp}
          role="img"
          aria-label="Interactive Software-Defined Network Topology Graph"
        >
          <defs>
            <pattern
              id="soc-grid"
              width="32"
              height="32"
              patternUnits="userSpaceOnUse"
            >
              <path
                d="M 32 0 L 0 0 0 32"
                fill="none"
                stroke="#141414"
                strokeWidth="1"
              />
            </pattern>
            <filter id="glow-green-svg" x="-40%" y="-40%" width="180%" height="180%">
              <feGaussianBlur stdDeviation="3.5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <filter id="glow-red-svg" x="-50%" y="-50%" width="200%" height="200%">
              <feGaussianBlur stdDeviation="4.5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <linearGradient id="metallic-green-node" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#268768" />
              <stop offset="50%" stopColor="#124A38" />
              <stop offset="100%" stopColor="#08241B" />
            </linearGradient>
            <linearGradient id="metallic-red-node" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#D93852" />
              <stop offset="50%" stopColor="#8F162B" />
              <stop offset="100%" stopColor="#4A0A16" />
            </linearGradient>
            <linearGradient id="metallic-target-node" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#7C1327" />
              <stop offset="55%" stopColor="#3B0A14" />
              <stop offset="100%" stopColor="#1C050A" />
            </linearGradient>
          </defs>

          <rect
            x={minX - 200}
            y={minY - 200}
            width={viewW + 400}
            height={viewH + 400}
            fill="url(#soc-grid)"
          />

          {/* Layer 1: Plane Labels */}
          <text
            x="24"
            y="68"
            fill="#555555"
            fontSize="11"
            fontFamily="JetBrains Mono, monospace"
          >
            CONTROL PLANE
          </text>
          <text
            x="24"
            y="194"
            fill="#555555"
            fontSize="11"
            fontFamily="JetBrains Mono, monospace"
          >
            DATA PLANE (CORE)
          </text>
          <text
            x="24"
            y="319"
            fill="#555555"
            fontSize="11"
            fontFamily="JetBrains Mono, monospace"
          >
            EDGE SWITCHES
          </text>
          <text
            x="24"
            y="474"
            fill="#555555"
            fontSize="11"
            fontFamily="JetBrains Mono, monospace"
          >
            HOST LAYER (10.0.0.x)
          </text>

          {/* Layer 2: Edges */}
          {links.map((link) => {
            const p1 = nodePositions[link.source];
            const p2 = nodePositions[link.target];
            if (!p1 || !p2) return null;

            const isControl = link.kind === 'control';
            const strokeWidth = isControl
              ? 1.5
              : Math.max(1.8, Math.min(7.5, 1.5 + (link.trafficVolume / 100) * 6));

            const strokeColor = link.isBlocked
              ? '#3A1118'
              : link.isAttackPath
              ? '#D93852'
              : isControl
              ? '#33594C'
              : '#145943';

            return (
              <g key={link.id}>
                {/* Base Line */}
                <line
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke={strokeColor}
                  strokeWidth={strokeWidth}
                  strokeOpacity={link.isAttackPath ? 0.9 : link.isBlocked ? 0.45 : 0.65}
                  strokeDasharray={
                    isControl ? '5 5' : link.isBlocked ? '4 6' : undefined
                  }
                  filter={link.isAttackPath ? 'url(#glow-red-svg)' : undefined}
                />
                {/* Animated Flow Overlay */}
                {!isControl && !link.isBlocked && (
                  <line
                    x1={p1.x}
                    y1={p1.y}
                    x2={p2.x}
                    y2={p2.y}
                    stroke={link.isAttackPath ? '#FFFFFF' : '#3BB78F'}
                    strokeWidth={link.isAttackPath ? 2 : 1.3}
                    strokeOpacity={link.isAttackPath ? 0.78 : 0.55}
                    strokeDasharray={link.isAttackPath ? '6 14' : '3 18'}
                    className={
                      link.isAttackPath
                        ? 'animate-flow-dash-fast'
                        : 'animate-flow-dash'
                    }
                  />
                )}
              </g>
            );
          })}

          {/* Layer 3: Controller (Hexagon) */}
          {(() => {
            const pos = nodePositions[controller.id];
            const isSelected = selectedNodeId === controller.id;
            const isDanger = controller.status === 'suspicious';
            const fill = isDanger ? 'url(#metallic-red-node)' : 'url(#metallic-green-node)';
            const stroke = isDanger ? '#D93852' : '#3BB78F';

            return (
              <g
                className="cursor-pointer"
                onClick={() => onSelectNode({ kind: 'controller', data: controller })}
                onPointerDown={(e) => {
                  e.stopPropagation();
                  setDraggingId(controller.id);
                }}
              >
                {isSelected && (
                  <polygon
                    points={hexagonPoints(pos.x, pos.y, 34)}
                    fill="none"
                    stroke="#FFFFFF"
                    strokeWidth="1.5"
                    strokeDasharray="4 3"
                  />
                )}
                <polygon
                  points={hexagonPoints(pos.x, pos.y, 26)}
                  fill={fill}
                  stroke={stroke}
                  strokeWidth="2.2"
                  filter={isDanger ? 'url(#glow-red-svg)' : 'url(#glow-green-svg)'}
                />
                <text
                  x={pos.x}
                  y={pos.y + 4}
                  textAnchor="middle"
                  fill="#FFFFFF"
                  fontSize="12"
                  fontWeight="700"
                  fontFamily="JetBrains Mono, monospace"
                >
                  c0
                </text>
                <text
                  x={pos.x + 36}
                  y={pos.y - 2}
                  fill="#FFFFFF"
                  fontSize="11.5"
                  fontWeight="600"
                >
                  Ryu Controller
                </text>
                <text
                  x={pos.x + 36}
                  y={pos.y + 13}
                  fill="#B5B5B5"
                  fontSize="10.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {controller.ip} · {controller.flowRulesInstalled} rules
                </text>
              </g>
            );
          })()}

          {/* Layer 4: Switches (Squares) */}
          {switches.map((sw) => {
            const pos = nodePositions[sw.id];
            const isSelected = selectedNodeId === sw.id;
            const isDanger = sw.status === 'suspicious';
            const fill = isDanger ? 'url(#metallic-red-node)' : 'url(#metallic-green-node)';
            const stroke = isDanger ? '#D93852' : '#3BB78F';

            return (
              <g
                key={sw.id}
                className="cursor-pointer"
                onClick={() => onSelectNode({ kind: 'switch', data: sw })}
                onPointerDown={(e) => {
                  e.stopPropagation();
                  setDraggingId(sw.id);
                }}
              >
                {isDanger && (
                  <rect
                    x={pos.x - 24}
                    y={pos.y - 24}
                    width="48"
                    height="48"
                    rx="11"
                    fill="none"
                    stroke="#D93852"
                    strokeWidth="2"
                    className="animate-danger-ring"
                  />
                )}
                {isSelected && (
                  <rect
                    x={pos.x - 27}
                    y={pos.y - 27}
                    width="54"
                    height="54"
                    rx="12"
                    fill="none"
                    stroke="#FFFFFF"
                    strokeWidth="1.5"
                    strokeDasharray="4 3"
                  />
                )}
                <rect
                  x={pos.x - 21}
                  y={pos.y - 21}
                  width="42"
                  height="42"
                  rx="9"
                  fill={fill}
                  stroke={stroke}
                  strokeWidth="2.2"
                  filter={isDanger ? 'url(#glow-red-svg)' : 'url(#glow-green-svg)'}
                />
                <text
                  x={pos.x}
                  y={pos.y + 4}
                  textAnchor="middle"
                  fill="#FFFFFF"
                  fontSize="12"
                  fontWeight="700"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {sw.id}
                </text>
                <text
                  x={pos.x}
                  y={pos.y + 36}
                  textAnchor="middle"
                  fill="#B5B5B5"
                  fontSize="10"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {sw.packetsPerSec.toLocaleString()} pps
                </text>
              </g>
            );
          })}

          {/* Layer 5: Hosts (Circles) */}
          {hosts.map((host) => {
            const pos = nodePositions[host.id];
            const isSelected = selectedNodeId === host.id;
            const isSuspicious = host.status === 'suspicious';
            const isTarget = host.status === 'target';
            const isBlocked = host.status === 'blocked';
            const isRateLimited = host.status === 'rate-limited';

            const fill = isBlocked
              ? '#111111'
              : isSuspicious
              ? 'url(#metallic-red-node)'
              : isTarget
              ? 'url(#metallic-target-node)'
              : isRateLimited
              ? '#111111'
              : 'url(#metallic-green-node)';

            const stroke = isBlocked
              ? '#8F162B'
              : isSuspicious || isTarget
              ? '#D93852'
              : isRateLimited
              ? '#B5B5B5'
              : '#3BB78F';

            return (
              <g
                key={host.id}
                className="cursor-pointer"
                onClick={() => onSelectNode({ kind: 'host', data: host })}
                onPointerDown={(e) => {
                  e.stopPropagation();
                  setDraggingId(host.id);
                }}
              >
                {(isSuspicious || isTarget) && (
                  <circle
                    cx={pos.x}
                    cy={pos.y}
                    r="21"
                    fill="none"
                    stroke="#D93852"
                    strokeWidth="2"
                    className="animate-danger-ring"
                  />
                )}
                {isSelected && (
                  <circle
                    cx={pos.x}
                    cy={pos.y}
                    r="24"
                    fill="none"
                    stroke="#FFFFFF"
                    strokeWidth="1.5"
                    strokeDasharray="4 3"
                  />
                )}
                <circle
                  cx={pos.x}
                  cy={pos.y}
                  r="17"
                  fill={fill}
                  stroke={stroke}
                  strokeWidth={isTarget ? 2.8 : 2}
                  strokeDasharray={isBlocked ? '3 3' : undefined}
                  filter={
                    isSuspicious || isTarget
                      ? 'url(#glow-red-svg)'
                      : !isBlocked
                      ? 'url(#glow-green-svg)'
                      : undefined
                  }
                />
                <text
                  x={pos.x}
                  y={pos.y + 4}
                  textAnchor="middle"
                  fill={isBlocked ? '#B5B5B5' : '#FFFFFF'}
                  fontSize="11"
                  fontWeight="700"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {host.id}
                </text>
                <text
                  x={pos.x}
                  y={pos.y + 31}
                  textAnchor="middle"
                  fill={isSuspicious || isTarget ? '#FFFFFF' : '#B5B5B5'}
                  fontSize="9.8"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {host.ip}
                </text>
                {isTarget && (
                  <text
                    x={pos.x}
                    y={pos.y - 24}
                    textAnchor="middle"
                    fill="#D93852"
                    fontSize="9.5"
                    fontWeight="700"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    TARGET
                  </text>
                )}
                {isBlocked && (
                  <text
                    x={pos.x}
                    y={pos.y - 24}
                    textAnchor="middle"
                    fill="#D93852"
                    fontSize="9"
                    fontWeight="600"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    BLOCKED
                  </text>
                )}
                {host.spoofingDetected && !isBlocked && (
                  <text
                    x={pos.x}
                    y={pos.y - 24}
                    textAnchor="middle"
                    fill="#D93852"
                    fontSize="9"
                    fontWeight="700"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    SPOOF
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {/* Footer helper strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1F1F1F] px-5 py-2.5 text-xs text-[#B5B5B5]">
        <span>
          Click any host, switch, or controller to inspect telemetry. Drag nodes to rearrange.
        </span>
        <span className="font-mono tabular-nums">
          {attackPaths.length > 0
            ? `${attackPaths.length} active attack path${attackPaths.length > 1 ? 's' : ''} highlighted`
            : 'All links operating within baseline thresholds'}
        </span>
      </div>
    </div>
  );
};
