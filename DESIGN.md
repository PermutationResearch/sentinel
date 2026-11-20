# Design System: Sentinel Investor Showcase

## 1. Visual Theme & Atmosphere
- Direction: Tactical Telemetry Brutalism with Editorial Restraint.
- Density: 5/10 (balanced data visibility, not cockpit overload).
- Variance: 7/10 (asymmetric chapter rhythm, strict section internals).
- Motion: 6/10 (sequenced reveals and section progress, no gimmicks).
- Core intent: one continuous operational surface for `Inspect -> Score -> Enforce -> Price`.

## 2. Color Calibration
- Canvas Dark: `#0A0A0A`.
- Surface Dark: `#101010`.
- Panel Dark: `#0B0B0B`.
- Structural Line: `#2A2A2A`.
- Primary Text: `#EAEAEA`.
- Secondary Text: `#BCBCBC`.
- Accent (single): `#E61919`.
- Success: `#4A9E5C`.
- Warning: `#94A3B8`.

Rules:
- Exactly one accent (`#E61919`) for urgency and active directional cues.
- No purple/blue neon gradients.
- No pure black `#000000` for content surfaces.
- No mixed warm/cool gray families inside same section.

## 3. Typography Architecture
- Display / Section headings: `Geist` or `Jost`, uppercase in tactical modules.
- Body: `Space Grotesk`.
- Data / labels / telemetry: `Space Mono`.
- Numeric highlights: tabular numbers (`font-variant-numeric: tabular-nums`).

Rules:
- Body line width target: <= 65ch.
- Large headings: tighter tracking (`-0.02em` to `-0.04em`).
- Labels: uppercase, mono, positive tracking (`0.06em` to `0.12em`).
- Avoid generic serif stacks in dashboard-style sections.

## 4. Layout Principles
- Desktop rhythm is chapter-based, but each chapter uses strict internal grids.
- `Inspect/Score/Enforce` and `Reputation Tiers` must feel like one physical panel.
- Use explicit section containers; no floating orphan cards.
- Structural lines are 1px and intentional.
- Avoid generic equal three-card marketing rows unless process clarity requires it.

Responsive rules:
- < 860px: telemetry process collapses to one column.
- No horizontal overflow on any viewport.
- Full-height hero uses `min-h-[100dvh]`, never `h-screen`.

## 5. Component Behaviors
### Telemetry Panel
- Outer shell: squared container with structural border.
- Inner steps: flat modules with low default opacity and active-state elevation via tone shift.
- Process meter: top rule that scales with scroll position.

### Tier Table
- Dense, mono, uppercase headers.
- Rows reveal/activate progressively tied to process scroll.
- No rounded-pill table cells.

### Buttons
- Primary CTA can be high contrast.
- Secondary CTA stays minimal; no liquid-glass treatment.
- Press feedback via subtle scale (`0.98`) allowed.

## 6. Motion Philosophy
- Motion is directional and informative, never decorative.
- Use IntersectionObserver and transform/opacity only.
- No heavy blur animation on scrolling containers.
- Progress indicators should map to real scroll position.

Baseline choreography:
- Stage cards activate in sequence as they enter.
- Tier rows activate in tandem with stage progression.
- Transition between process and pricing is continuity-first (shared panel language).

## 7. Performance & Engineering Constraints
- Animate only `transform` and `opacity`.
- Keep textures static or fixed-layer; avoid repaint-heavy effects.
- Avoid `window.scroll` work that cannot be throttled or bounded.
- All interactive additions must degrade gracefully with reduced motion.

## 8. Content Tone
- Direct and specific language.
- No hype clichés (`next-gen`, `game changer`, `seamless`, `unleash`).
- Quantify claims with concrete timing, cost, and multiplier values.
- Prefer active voice and operational phrasing.

## 9. Anti-Patterns (Never Do)
- No emoji in UI content.
- No AI-purple default palette.
- No random glow layers with no semantic purpose.
- No abrupt dark/light section jumps without rationale.
- No generic placeholder names/copy for key business claims.
- No dead `#` links for primary actions.

## 10. Implementation Checklist
- Process + tiers share one visual shell language.
- Accent color appears only where semantic urgency is intended.
- Scroll sequence works on desktop and mobile fallback remains readable.
- Tier rows and stage cards have clear active/inactive contrast.
- Section transitions preserve continuity before stylistic effects.
