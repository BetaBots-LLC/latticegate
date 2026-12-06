import { MARK_RADIUS, markPoints } from "~/brand/mark";

/** The lattice mark. Decorative: the name next to it carries the meaning. */
export const Mark = ({ className }: { className?: string }) => (
  <svg viewBox="0 0 32 32" width="28" height="28" aria-hidden="true" focusable="false" className={className}>
    {markPoints.map((point, index) => (
      <circle
        key={`${point.x}-${point.y}`}
        cx={point.x}
        cy={point.y}
        r={MARK_RADIUS}
        className={index === 0 ? "fill-signal" : "fill-foreground"}
      />
    ))}
  </svg>
);
