import { EdgeLabelRenderer, useViewportStore, type EdgeProps } from "@xyflow/react";
import { edgeWidth } from "./overview";

// RelationshipEdge renders a Neo4j-style edge: a gentle fixed-curvature bezier
// (not React Flow's wild routing curves), a directional arrowhead, and an
// label for the edges the parent chose to label (the selected node's and the
// active attack path's). The curve is a simple symmetric bow — consistent regardless
// of handle position — so edges look clean and intentional, not like routing
// artifacts.
export function RelationshipEdge({
  id,
  sourceX, sourceY,
  targetX, targetY,
  style,
  label,
  selected,
  data,
  markerEnd,
}: EdgeProps) {
  const zoom = useViewportStore((s) => s.transform[2]);

  // Straight-line midpoint + small perpendicular offset for a gentle fixed bow.
  // At close zoom we increase the bow slightly so parallel edges separate.
  const dx = targetX - sourceX;
  const dy = targetY - sourceY;
  const len = Math.sqrt(dx * dx + dy * dy) || 1;
  // Perpendicular unit vector
  const px = -dy / len;
  const py = dx / len;
  const bow = Math.min(len * 0.08, 20); // max 20px bow — subtle, not dramatic
  const mx = (sourceX + targetX) / 2 + px * bow;
  const my = (sourceY + targetY) / 2 + py * bow;

  // Build a simple quadratic bezier path for the fixed-bow curve.
  const path = `M ${sourceX} ${sourceY} Q ${mx} ${my} ${targetX} ${targetY}`;

  const strokeColor = (style?.stroke as string) ?? "var(--graph-border-2)";
  const strokeWidth = edgeWidth(Math.max((style?.strokeWidth as number) ?? 1, selected ? 2 : 0), zoom);
  const opacity = (style?.opacity as number) ?? 1;
  const midX = (sourceX + targetX) / 2 + px * bow * 0.5;
  const midY = (sourceY + targetY) / 2 + py * bow * 0.5;

  const onPath = data?.onPath === true;
  const showLabel = label && zoom > 0.5;

  return (
    <>
      {/* Wider invisible hit area so edges are easy to click */}
      <path
        id={`${id}-hit`}
        d={path}
        fill="none"
        strokeWidth={16}
        stroke="transparent"
        strokeOpacity={0}
      />
      <path
        id={id}
        d={path}
        fill="none"
        stroke={strokeColor}
        strokeWidth={strokeWidth}
        opacity={opacity}
        markerEnd={markerEnd}
        style={{ transition: "opacity 0.15s, stroke-width 0.1s", filter: onPath ? `drop-shadow(0 0 6px ${strokeColor})` : undefined }}
      />
      {showLabel && (
        <EdgeLabelRenderer>
          <div
            className="vg-edge-label"
            data-on-path={onPath ? "true" : "false"}
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${midX}px, ${midY}px)`,
              background: "var(--g-label-bg)",
              border: onPath ? `1px solid ${strokeColor}` : "1px solid var(--graph-border-2)",
              borderLeftColor: strokeColor,
              borderRadius: 4,
              padding: onPath ? "2px 7px" : "1px 5px",
              fontSize: onPath ? 12 : 10,
              color: strokeColor,
              letterSpacing: "0.05em",
              textTransform: "uppercase",
              fontWeight: 500,
              pointerEvents: "none",
              whiteSpace: "nowrap",
              backdropFilter: "blur(4px)",
            }}
          >
            {label as string}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}
