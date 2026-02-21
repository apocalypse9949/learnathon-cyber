import React, { useMemo } from 'react';
import ReactFlow, {
  Background,
  Controls,
  MiniMap,
  type Node,
  type Edge,
  type NodeProps,
  Handle,
  Position
} from 'reactflow';
import dagre from 'dagre';
import 'reactflow/dist/style.css';

/* ───────────────────────────────────────────────────────────
 *  Dagre layout engine — computes clean hierarchical positions
 * ─────────────────────────────────────────────────────────── */
const NODE_WIDTH = 160;
const NODE_HEIGHT = 44;
const HUB_WIDTH = 130;
const HUB_HEIGHT = 60;

function getLayoutedElements(nodes: Node[], edges: Edge[], direction = 'LR') {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));

  g.setGraph({
    rankdir: direction,   // LR = left-to-right hierarchy
    nodesep: 40,          // vertical gap between nodes in same rank  
    ranksep: 120,         // horizontal gap between ranks
    edgesep: 20,          // gap between edges
    marginx: 30,
    marginy: 30,
  });

  // Add nodes to dagre graph
  nodes.forEach((node) => {
    const isHub = node.data?.nodeType === 'hub';
    g.setNode(node.id, {
      width: isHub ? HUB_WIDTH : NODE_WIDTH,
      height: isHub ? HUB_HEIGHT : NODE_HEIGHT,
    });
  });

  // Add edges to dagre graph
  edges.forEach((edge) => {
    g.setEdge(edge.source, edge.target);
  });

  // Compute layout
  dagre.layout(g);

  // Apply computed positions back to nodes
  const layoutedNodes = nodes.map((node) => {
    const nodeWithPosition = g.node(node.id);
    const isHub = node.data?.nodeType === 'hub';
    const w = isHub ? HUB_WIDTH : NODE_WIDTH;
    const h = isHub ? HUB_HEIGHT : NODE_HEIGHT;

    return {
      ...node,
      position: {
        x: nodeWithPosition.x - w / 2,
        y: nodeWithPosition.y - h / 2,
      },
      // Set source/target handle positions based on direction
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
    };
  });

  return { nodes: layoutedNodes, edges };
}

/* ───────────────────────────────────────────────────────────
 *  Custom Node Component — clean cyberpunk styled node
 * ─────────────────────────────────────────────────────────── */
const CustomNode: React.FC<NodeProps> = ({ data }) => {
  const nodeType = data.nodeType as string;
  const category = data.category as string;

  const colorMap: Record<string, { bg: string; border: string; text: string; glow: string; tag: string }> = {
    hub: {
      bg: 'rgba(0, 243, 255, 0.15)',
      border: '#00f3ff',
      text: '#00f3ff',
      glow: '0 0 20px rgba(0, 243, 255, 0.5), inset 0 0 15px rgba(0, 243, 255, 0.1)',
      tag: 'HUB'
    },
    attacker: {
      bg: 'rgba(255, 0, 85, 0.12)',
      border: '#ff0055',
      text: '#ff0055',
      glow: '0 0 12px rgba(255, 0, 85, 0.4)',
      tag: 'EXT'
    },
    internal: {
      bg: 'rgba(0, 255, 157, 0.1)',
      border: '#00ff9d',
      text: '#00ff9d',
      glow: '0 0 10px rgba(0, 255, 157, 0.3)',
      tag: 'INT'
    },
    target: {
      bg: 'rgba(252, 238, 10, 0.08)',
      border: '#fcee0a',
      text: '#fcee0a',
      glow: '0 0 10px rgba(252, 238, 10, 0.3)',
      tag: 'DST'
    }
  };

  const scheme = colorMap[category] || colorMap.target;
  const isHub = nodeType === 'hub';

  return (
    <div style={{
      background: scheme.bg,
      border: `${isHub ? '2px' : '1px'} solid ${scheme.border}`,
      borderRadius: isHub ? '12px' : '6px',
      padding: isHub ? '14px 20px' : '6px 12px',
      color: scheme.text,
      fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
      fontSize: isHub ? '0.8em' : '0.68em',
      fontWeight: isHub ? 700 : 500,
      boxShadow: scheme.glow,
      backdropFilter: 'blur(8px)',
      textAlign: 'center',
      whiteSpace: 'nowrap',
      position: 'relative',
      letterSpacing: isHub ? '2px' : '0.5px',
      textTransform: isHub ? 'uppercase' : 'none',
      maxWidth: `${NODE_WIDTH}px`,
      overflow: 'hidden',
      textOverflow: 'ellipsis',
      display: 'flex',
      alignItems: 'center',
      gap: '6px',
    }}>
      {/* Connection handles */}
      <Handle type="target" position={Position.Left} style={{
        background: scheme.border, border: 'none',
        width: 5, height: 5, boxShadow: `0 0 6px ${scheme.border}`
      }} />
      <Handle type="source" position={Position.Right} style={{
        background: scheme.border, border: 'none',
        width: 5, height: 5, boxShadow: `0 0 6px ${scheme.border}`
      }} />

      {/* Tag label */}
      {!isHub && (
        <span style={{
          fontSize: '0.7em',
          opacity: 0.5,
          letterSpacing: '1px',
          flexShrink: 0,
        }}>
          {scheme.tag}
        </span>
      )}

      {/* Main label */}
      <span style={{
        overflow: 'hidden',
        textOverflow: 'ellipsis',
      }}>
        {data.label}
      </span>
    </div>
  );
};

/* ───────────────────────────────────────────────────────────
 *  ThreatGraph Component
 * ─────────────────────────────────────────────────────────── */
interface ThreatGraphProps {
  nodes: Node[];
  edges: Edge[];
}

const ThreatGraph: React.FC<ThreatGraphProps> = ({ nodes, edges }) => {
  const nodeTypes = useMemo(() => ({ custom: CustomNode }), []);

  // Apply dagre layout whenever nodes/edges change
  const { nodes: layoutedNodes, edges: layoutedEdges } = useMemo(() => {
    if (nodes.length === 0) return { nodes: [], edges: [] };
    return getLayoutedElements(nodes, edges, 'LR');
  }, [nodes, edges]);

  const defaultEdgeOptions = useMemo(() => ({
    type: 'smoothstep',
    style: { strokeWidth: 2 },
  }), []);

  return (
    <div style={{
      height: '100%',
      width: '100%',
      minHeight: '400px',
      background: 'radial-gradient(ellipse at center, rgba(0, 243, 255, 0.03) 0%, transparent 70%)',
      position: 'relative',
    }}>
      <style>{`
        @keyframes pulse {
          0%, 100% { opacity: 0.3; }
          50% { opacity: 0.8; }
        }
        .react-flow__edge-text {
          fill: #94a3b8 !important;
          font-size: 9px !important;
          font-family: 'JetBrains Mono', monospace !important;
        }
        .react-flow__edge-textbg {
          fill: rgba(5, 5, 9, 0.7) !important;
        }
        .react-flow__controls {
          background: rgba(10, 15, 24, 0.9) !important;
          border: 1px solid #1e293b !important;
          border-radius: 6px !important;
          box-shadow: 0 0 10px rgba(0, 243, 255, 0.15) !important;
        }
        .react-flow__controls-button {
          background: transparent !important;
          border-bottom: 1px solid #1e293b !important;
        }
        .react-flow__controls-button:hover {
          background: rgba(0, 243, 255, 0.1) !important;
        }
        .react-flow__controls-button svg {
          fill: #00f3ff !important;
        }
        .react-flow__minimap {
          background: rgba(5, 5, 9, 0.9) !important;
          border: 1px solid #1e293b !important;
          border-radius: 6px !important;
        }
        .react-flow__attribution { display: none !important; }
      `}</style>

      <ReactFlow
        nodes={layoutedNodes}
        edges={layoutedEdges}
        nodeTypes={nodeTypes}
        defaultEdgeOptions={defaultEdgeOptions}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        proOptions={{ hideAttribution: true }}
        minZoom={0.2}
        maxZoom={2.5}
        nodesDraggable={true}
        nodesConnectable={false}
      >
        <Background
          color="rgba(0, 243, 255, 0.06)"
          gap={25}
          size={1}
        />
        <Controls showInteractive={false} />
        <MiniMap
          nodeColor={(node: Node) => {
            const cat = node.data?.category;
            if (cat === 'hub') return '#00f3ff';
            if (cat === 'attacker') return '#ff0055';
            if (cat === 'internal') return '#00ff9d';
            return '#fcee0a';
          }}
          maskColor="rgba(5, 5, 9, 0.8)"
          style={{ height: 70, width: 110 }}
        />
      </ReactFlow>
    </div>
  );
};

export default ThreatGraph;
