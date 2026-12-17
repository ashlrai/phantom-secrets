// A full-page, decorative scene: atmospheric light, a perspective grid and agents working along lanes.
// Pure CSS: only transform and opacity animate, so the compositor does the work and no JavaScript ships.
// Reduced motion freezes it; narrow screens draw fewer lanes. See .phm-backdrop in globals.css.
const LANES = [
  { y: 12, depth: "far", duration: 38, delay: -6, tone: "cyan" },
  { y: 27, depth: "mid", duration: 26, delay: -14, tone: "blue" },
  { y: 41, depth: "near", duration: 19, delay: -3, tone: "indigo" },
  { y: 56, depth: "far", duration: 34, delay: -21, tone: "blue" },
  { y: 69, depth: "mid", duration: 24, delay: -9, tone: "cyan" },
  { y: 82, depth: "near", duration: 21, delay: -16, tone: "indigo" },
  { y: 94, depth: "far", duration: 40, delay: -27, tone: "cyan" },
] as const;

export function SiteBackdrop() {
  return (
    <div className="phm-backdrop" aria-hidden="true">
      <div className="phm-backdrop__aurora" />
      <div className="phm-backdrop__beams" />
      <div className="phm-backdrop__mesh" />
      <div className="phm-backdrop__horizon" />
      <div className="phm-backdrop__grid" />
      <div className="phm-backdrop__dust" />
      <div className="phm-backdrop__core" />
      <div className="phm-backdrop__field">
        {LANES.map((lane, index) => (
          <div
            key={index}
            className="phm-lane"
            data-depth={lane.depth}
            data-tone={lane.tone}
            style={{ top: lane.y + "%", "--lane-duration": lane.duration + "s", "--lane-delay": lane.delay + "s" } as React.CSSProperties}
          >
            <i className="phm-lane__rail" />
            <b className="phm-lane__packet" />
            <b className="phm-lane__packet phm-lane__packet--late" />
            <s className="phm-lane__agent" style={{ left: 22 + ((index * 17) % 56) + "%" }} />
          </div>
        ))}
      </div>
      <div className="phm-backdrop__scrim" />
      <div className="phm-backdrop__grain" />
    </div>
  );
}
