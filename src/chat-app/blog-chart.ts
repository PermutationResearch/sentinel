/**
 * Charts for blog posts, drawn as static SVG in the post's own page (no script,
 * which the chat's content-security policy forbids). A post writes a fenced
 * block whose language is "chart" and whose body is JSON, in one of three styles.
 *
 * One gradient line (the throughput reference): "points".
 *   { "title": "Total throughput", "subtitle": "output tokens per second",
 *     "x": { "label": "concurrent streams", "scale": "log2", "ticks": [1, 2, 4, 8] },
 *     "y": { "max": 12000, "step": 2000 },
 *     "points": [[1, 455], [2, 640], [4, 930], [8, 1350]],
 *     "labels": [{ "x": 8, "text": "1,350", "bold": true }],
 *     "caption": "where the numbers come from" }
 *
 * Several flat lines (the cost reference): "series", with an optional shaded
 * "band" between two of them, dotted vertical "markers", a rotated y title and
 * money ticks ("prefix": "$", "compact": true draws 40000 as $40k).
 *   { "x": { "ticks": [0, 64, 128, 192, 256], "label": "subagents" },
 *     "y": { "max": 40000, "step": 10000, "prefix": "$", "compact": true, "label": "per month" },
 *     "series": [{ "name": "Hosted", "points": [[0, 0], [256, 37400]], "labelAt": 200 },
 *                { "name": "Ours", "points": [[0, 0], [256, 9000]], "below": true },
 *                { "name": "Your station", "points": [[0, 163], [256, 163]] }],
 *     "band": { "from": 0, "to": 1, "text": "what the station saves" },
 *     "markers": [{ "x": 32, "text": "32-agent swarm" }],
 *     "labels": [{ "x": 32, "series": 0, "text": "$4.7k/mo" }] }
 *
 * Grouped horizontal bars (the comparison reference): "groups". Each bar starts
 * at 0 (grey when negative), an optional "range" draws a whisker with open dots
 * at both ends, and the value is written after it ("signed" adds a + sign,
 * "decimals" fixes the decimals on values). Below-0 values widen the axis to fit.
 *   { "x": { "ticks": [0, 10, 20, 30, 40], "suffix": "%", "signed": true },
 *     "groups": [{ "name": "DGX Spark", "rows": [
 *       { "label": "served, 512-token prompts", "value": 14.1, "range": [5.8, 25.2] }] }] }
 *
 * Lines are drawn in the private chat's palette, in order: navy, blue, magenta,
 * orange (a series may set its own "color" as #rgb or #rrggbb). Every string is
 * escaped and numbers must be finite. A chart that cannot be drawn renders a
 * visible notice, and scripts/build-chat-blog.ts fails on it.
 */

import { escapeHtml } from "./blog.js";

export const CHART_ERROR_CLASS = "chart-error";

type Point = [number, number];
type Series = {
	name: string;
	color: string;
	points: Point[];
	labelAt: number | null;
	/** The name goes under the line instead of over it. */
	below: boolean;
};
type ChartSpec = {
	title: string;
	subtitle: string;
	x: { label: string; scale: "linear" | "log2"; ticks: number[] };
	y: {
		max: number;
		step: number;
		min: number;
		label: string;
		prefix: string;
		suffix: string;
		compact: boolean;
	};
	/** One gradient line, or several flat ones. */
	gradient: boolean;
	series: Series[];
	band: { from: number; to: number; text: string } | null;
	markers: { x: number; text: string }[];
	labels: { x: number; text: string; bold: boolean; series: number }[];
	caption: string;
};

type BarRow = { label: string; value: number; range: [number, number] | null };
type BarSpec = {
	title: string;
	subtitle: string;
	x: {
		ticks: number[];
		prefix: string;
		suffix: string;
		signed: boolean;
		/** Decimals on the value labels, so 28 can read 28.0. */
		decimals: number | null;
	};
	groups: { name: string; rows: BarRow[] }[];
	caption: string;
};

const W = 616;
const H = 420;
const STOPS: [number, string][] = [
	[0, "#2c2f86"],
	[0.3, "#c8259b"],
	[0.58, "#ff3b52"],
	[0.82, "#ff5a36"],
	[1, "#ff8a3d"],
];
/** The private chat's chart colours, in series order. */
export const CHART_PALETTE = ["#1f3a5f", "#2563eb", "#d6246e", "#f97316"];

const finite = (value: unknown): value is number =>
	typeof value === "number" && Number.isFinite(value);
const text = (value: unknown, max = 200): string =>
	typeof value === "string" ? value.slice(0, max) : "";
const isPoints = (value: unknown): value is Point[] =>
	Array.isArray(value) &&
	value.length >= 2 &&
	value.every(
		(p) => Array.isArray(p) && p.length === 2 && finite(p[0]) && finite(p[1]),
	);
const sorted = (points: Point[]): Point[] =>
	[...points].sort((a, b) => a[0] - b[0]);

/** The JSON as written: every field unknown until checked. */
type Loose = Record<string, unknown>;
const loose = (value: unknown): Loose =>
	value && typeof value === "object" && !Array.isArray(value)
		? (value as Loose)
		: {};
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const index = (value: unknown, of: readonly unknown[]): number | null =>
	Number.isInteger(value) && of[value as number] !== undefined
		? (value as number)
		: null;

const ROW_LABEL_MAX = 46;

function readBarSpec(s: Loose): BarSpec | string {
	const sx = loose(s.x);
	const ticks = sx.ticks;
	if (!Array.isArray(ticks) || ticks.length < 2 || !ticks.every(finite))
		return "x.ticks needs at least two numbers";
	if (Math.min(...ticks) > 0 || Math.max(...ticks) < 0)
		return "x.ticks must reach 0, where the bars start";
	const entries = list(s.groups);
	if (entries.length < 1 || entries.length > 6)
		return "groups needs one to six groups";
	const groups: BarSpec["groups"] = [];
	for (const [g, entry] of entries.entries()) {
		const group = loose(entry);
		const rowEntries = list(group.rows);
		if (rowEntries.length < 1 || rowEntries.length > 8)
			return `group ${g + 1} needs one to eight rows`;
		const rows: BarRow[] = [];
		for (const [i, rowEntry] of rowEntries.entries()) {
			const row = loose(rowEntry);
			const where = `group ${g + 1}, row ${i + 1}`;
			if (!finite(row.value)) return `${where} needs a numeric value`;
			if (typeof row.label === "string" && row.label.length > ROW_LABEL_MAX)
				return `${where}: labels hold at most ${ROW_LABEL_MAX} characters`;
			let range: BarRow["range"] = null;
			if (row.range !== undefined) {
				const [low, high] = list(row.range);
				if (!finite(low) || !finite(high) || low > high)
					return `${where}: range is [low, high]`;
				range = [low, high];
			}
			rows.push({ label: text(row.label), value: row.value, range });
		}
		groups.push({ name: text(group.name, 40), rows });
	}
	if (groups.reduce((sum, group) => sum + group.rows.length, 0) > 16)
		return "a bar chart holds at most 16 rows";
	return {
		title: text(s.title),
		subtitle: text(s.subtitle),
		x: {
			ticks,
			prefix: text(sx.prefix, 4),
			suffix: text(sx.suffix, 8),
			signed: sx.signed === true,
			decimals:
				Number.isInteger(sx.decimals) &&
				(sx.decimals as number) >= 0 &&
				(sx.decimals as number) <= 3
					? (sx.decimals as number)
					: null,
		},
		groups,
		caption: text(s.caption, 300),
	};
}

/** Checks the JSON and returns a spec, or the reason it cannot be drawn. */
export function readChartSpec(raw: string): ChartSpec | BarSpec | string {
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		return "the chart block is not valid JSON";
	}
	const s = loose(parsed);
	if (s.groups !== undefined) return readBarSpec(s);
	const sx = loose(s.x);
	const sy = loose(s.y);
	const ticks = sx.ticks;
	if (!Array.isArray(ticks) || ticks.length < 2 || !ticks.every(finite))
		return "x.ticks needs at least two numbers";
	const log = sx.scale === "log2";
	if (log && !ticks.every((t) => t > 0))
		return "a log2 axis needs ticks above 0";
	const { max, step } = sy;
	if (!finite(max) || !finite(step) || step <= 0)
		return "y needs a max and a step above 0";
	const min = finite(sy.min) ? sy.min : 0;
	if (max <= min) return "y.max must be above y.min";
	if ((max - min) / step > 12) return "y.step leaves more than 12 grid lines";

	let series: Series[];
	const gradient = s.series === undefined;
	if (gradient) {
		if (!isPoints(s.points)) return "points needs at least two [x, y] pairs";
		series = [
			{
				name: "",
				color: "",
				points: sorted(s.points),
				labelAt: null,
				below: false,
			},
		];
	} else {
		const lines = s.series;
		if (!Array.isArray(lines) || lines.length < 1 || lines.length > 4)
			return "series needs one to four lines";
		series = [];
		for (const [i, entry] of lines.entries()) {
			const line = loose(entry);
			if (!isPoints(line.points))
				return `series ${i + 1} needs at least two [x, y] pairs`;
			const color =
				typeof line.color === "string" &&
				/^#(?:[0-9a-f]{3}|[0-9a-f]{6})$/i.test(line.color)
					? line.color
					: (CHART_PALETTE[i] as string);
			series.push({
				name: text(line.name, 60),
				color,
				points: sorted(line.points),
				labelAt: finite(line.labelAt) ? line.labelAt : null,
				below: line.below === true,
			});
		}
	}
	if (log && !series.every((line) => line.points.every((p) => p[0] > 0)))
		return "a log2 axis needs x above 0";

	let band: ChartSpec["band"] = null;
	if (s.band !== undefined) {
		const sb = loose(s.band);
		const from = index(sb.from, series);
		const to = index(sb.to, series);
		if (from === null || to === null || from === to)
			return "band.from and band.to must name two different series";
		band = { from, to, text: text(sb.text, 60) };
	}
	const markers: ChartSpec["markers"] = [];
	for (const entry of list(s.markers)) {
		const m = loose(entry);
		if (!finite(m.x)) return "each marker needs a numeric x";
		markers.push({ x: m.x, text: text(m.text, 40) });
	}
	const labels: ChartSpec["labels"] = [];
	for (const entry of list(s.labels)) {
		const l = loose(entry);
		const on = l.series === undefined ? 0 : index(l.series, series);
		if (!finite(l.x) || typeof l.text !== "string" || on === null)
			return "each label needs a numeric x, a text and, if given, an existing series";
		labels.push({
			x: l.x,
			text: text(l.text, 40),
			bold: l.bold === true,
			series: on,
		});
	}
	return {
		title: text(s.title),
		subtitle: text(s.subtitle),
		x: { label: text(sx.label), scale: log ? "log2" : "linear", ticks },
		y: {
			max,
			step,
			min,
			label: text(sy.label, 40),
			prefix: text(sy.prefix, 4),
			suffix: text(sy.suffix, 8),
			compact: sy.compact === true,
		},
		gradient,
		series,
		band,
		markers,
		labels,
		caption: text(s.caption, 300),
	};
}

/** The line's value at x, between its points (flat beyond its ends). */
function valueAt(points: Point[], at: number): number {
	const first = points[0] as Point;
	const last = points.at(-1) as Point;
	if (at <= first[0]) return first[1];
	if (at >= last[0]) return last[1];
	for (let i = 1; i < points.length; i++) {
		const [x0, y0] = points[i - 1] as Point;
		const [x1, y1] = points[i] as Point;
		if (at <= x1) return y0 + ((y1 - y0) * (at - x0)) / (x1 - x0 || 1);
	}
	return last[1];
}

const r = (v: number) => Math.round(v * 10) / 10;

/** The frame every style shares: title, subtitle, caption and the SVG itself. */
function figure(
	head: { title: string; subtitle: string; caption: string },
	height: number,
	defs: string[],
	body: string[],
): string {
	const title = escapeHtml(head.title || "Chart");
	return `<figure class="chart">
<svg viewBox="0 0 ${W} ${height}" role="img" aria-label="${title}">
${defs.length ? `<defs>${defs.join("")}</defs>` : ""}
${head.title ? `<text class="chart-title" x="32" y="48">${escapeHtml(head.title)}</text>` : ""}
${head.subtitle ? `<text class="chart-subtitle" x="32" y="72">${escapeHtml(head.subtitle)}</text>` : ""}
${body.join("\n")}
${head.caption ? `<text class="chart-caption" x="32" y="${height - 18}">${escapeHtml(head.caption)}</text>` : ""}
</svg>
</figure>`;
}

const BAR_STOPS: [number, string][] = [
	[0, "#2c2f86"],
	[0.5, "#c8259b"],
	[0.78, "#ff2d8a"],
	[1, "#ff3b52"],
];

function renderBars(spec: BarSpec, n: number): string {
	const { x } = spec;
	const ROW = 26;
	const GROUP = 32;
	const top = spec.subtitle ? 100 : 80;
	const rows = spec.groups.reduce((sum, group) => sum + group.rows.length, 0);
	const bottom = top + spec.groups.length * GROUP + rows * ROW + 8;
	const height = bottom + (spec.caption ? 70 : 44);
	const plot = { left: 290, right: W - 62 };
	const hi = Math.max(...x.ticks);
	// Room left of the lowest tick for whatever reaches below it.
	const reached = Math.min(
		...spec.groups.flatMap((group) =>
			group.rows.flatMap((row) => [row.value, ...(row.range ?? [])]),
		),
	);
	const first = Math.min(...x.ticks);
	const lo =
		reached < first ? reached - (hi - Math.min(reached, first)) * 0.03 : first;
	const px = (v: number) =>
		plot.left +
		((Math.min(Math.max(v, lo), hi) - lo) / (hi - lo)) *
			(plot.right - plot.left);
	const format = (v: number, decimals: number | null = null) =>
		`${v < 0 ? "-" : x.signed && v > 0 ? "+" : ""}${x.prefix}${Math.abs(v).toLocaleString("en-US", decimals === null ? { maximumFractionDigits: 2 } : { minimumFractionDigits: decimals, maximumFractionDigits: decimals })}${x.suffix}`;
	const zero = px(0);

	const body: string[] = [];
	for (const t of x.ticks)
		body.push(
			`<line class="${t === 0 ? "chart-axis" : "chart-grid"}" x1="${r(px(t))}" x2="${r(px(t))}" y1="${top + 8}" y2="${bottom}"/>`,
			`<text class="chart-tick" x="${r(px(t))}" y="${bottom + 22}" text-anchor="middle">${escapeHtml(format(t))}</text>`,
		);
	let at = top;
	for (const group of spec.groups) {
		at += GROUP;
		body.push(
			`<text class="chart-group" x="32" y="${at - 9}">${escapeHtml(group.name)}</text>`,
		);
		for (const row of group.rows) {
			const mid = at + ROW / 2;
			const end = px(row.value);
			// At least 2px wide, so a value near 0 still shows a bar.
			const width = Math.max(Math.abs(end - zero), 2);
			const left = row.value < 0 ? Math.min(end, zero - 2) : zero;
			body.push(
				`<text class="chart-row-label" x="44" y="${r(mid + 4)}">${escapeHtml(row.label)}</text>`,
				row.value < 0
					? `<rect class="chart-bar neg" x="${r(left)}" y="${r(mid - 7)}" width="${r(width)}" height="14"/>`
					: `<rect class="chart-bar" x="${r(left)}" y="${r(mid - 7)}" width="${r(width)}" height="14" fill="url(#chart-bar-${n})"/>`,
			);
			let reach = Math.max(end, zero);
			if (row.range) {
				const [a, b] = row.range.map(px) as [number, number];
				reach = Math.max(reach, b);
				body.push(
					`<line class="chart-whisker" x1="${r(a)}" x2="${r(b)}" y1="${r(mid)}" y2="${r(mid)}"/>`,
					`<circle class="chart-end" cx="${r(a)}" cy="${r(mid)}" r="3"/>`,
					`<circle class="chart-end" cx="${r(b)}" cy="${r(mid)}" r="3"/>`,
				);
			}
			body.push(
				`<text class="chart-value" x="${r(reach + 7)}" y="${r(mid + 4)}">${escapeHtml(format(row.value, x.decimals))}</text>`,
			);
			at += ROW;
		}
	}
	const stops = BAR_STOPS.map(
		([offset, color]) => `<stop offset="${offset}" stop-color="${color}"/>`,
	).join("");
	return figure(
		spec,
		height,
		[
			`<linearGradient id="chart-bar-${n}" gradientUnits="userSpaceOnUse" x1="${r(zero)}" y1="0" x2="${plot.right}" y2="0">${stops}</linearGradient>`,
		],
		body,
	);
}

/** `n` numbers the chart within its page, so two charts never share gradient ids. */
export function renderChart(raw: string, n = 1): string {
	const spec = readChartSpec(raw);
	if (typeof spec === "string")
		return `<p class="${CHART_ERROR_CLASS}">Chart could not be drawn: ${escapeHtml(spec)}.</p>`;
	if ("groups" in spec) return renderBars(spec, n);
	const { x, y } = spec;
	const plot = {
		left: y.label ? 84 : 64,
		right: W - 28,
		top: 108,
		bottom: H - 92,
	};
	const tx = (v: number) => (x.scale === "log2" ? Math.log2(v) : v);
	const x0 = tx(Math.min(...x.ticks));
	const x1 = tx(Math.max(...x.ticks));
	const px = (v: number) =>
		plot.left + ((tx(v) - x0) / (x1 - x0 || 1)) * (plot.right - plot.left);
	const py = (v: number) =>
		plot.bottom -
		((Math.min(Math.max(v, y.min), y.max) - y.min) / (y.max - y.min)) *
			(plot.bottom - plot.top);
	const number = (v: number) => {
		if (!y.compact)
			return v.toLocaleString("en-US", { maximumFractionDigits: 2 });
		const [scaled, unit] =
			Math.abs(v) >= 1e6
				? [v / 1e6, "M"]
				: Math.abs(v) >= 1e3
					? [v / 1e3, "k"]
					: [v, ""];
		return `${Math.round(scaled * 10) / 10}${unit}`;
	};
	const yText = (v: number) => `${y.prefix}${number(v)}${y.suffix}`;

	const parts: string[] = [];
	for (let v = y.min; v <= y.max + 1e-9; v += y.step)
		parts.push(
			`<line class="chart-grid" x1="${plot.left}" x2="${plot.right}" y1="${r(py(v))}" y2="${r(py(v))}"/>`,
			`<text class="chart-tick" x="${plot.left - 12}" y="${r(py(v) + 4)}" text-anchor="end">${escapeHtml(yText(v))}</text>`,
		);
	parts.push(
		`<line class="chart-axis" x1="${plot.left}" x2="${plot.right}" y1="${plot.bottom}" y2="${plot.bottom}"/>`,
	);
	for (const t of x.ticks)
		parts.push(
			`<line class="chart-axis" x1="${r(px(t))}" x2="${r(px(t))}" y1="${plot.bottom}" y2="${plot.bottom + 5}"/>`,
			`<text class="chart-tick" x="${r(px(t))}" y="${plot.bottom + 22}" text-anchor="middle">${escapeHtml(t.toLocaleString("en-US"))}</text>`,
		);
	for (const m of spec.markers)
		parts.push(
			`<line class="chart-marker" x1="${r(px(m.x))}" x2="${r(px(m.x))}" y1="${plot.top - 6}" y2="${plot.bottom}"/>`,
			m.text
				? `<text class="chart-marker-label" x="${r(px(m.x) + 5)}" y="${plot.top + 6}">${escapeHtml(m.text)}</text>`
				: "",
		);

	const path = (points: Point[]) =>
		points
			.map((p, i) => `${i ? "L" : "M"}${r(px(p[0]))} ${r(py(p[1]))}`)
			.join(" ");
	const defs: string[] = [];
	if (spec.gradient) {
		const line = spec.series[0] as Series;
		const first = line.points[0] as Point;
		const last = line.points.at(-1) as Point;
		const stops = STOPS.map(
			([at, color]) => `<stop offset="${at}" stop-color="${color}"/>`,
		).join("");
		defs.push(
			`<linearGradient id="chart-line-${n}" gradientUnits="userSpaceOnUse" x1="${plot.left}" y1="0" x2="${plot.right}" y2="0">${stops}</linearGradient>`,
			`<linearGradient id="chart-fade-${n}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff" stop-opacity="0.9"/><stop offset="1" stop-color="#fff" stop-opacity="0.35"/></linearGradient>`,
			`<mask id="chart-mask-${n}"><rect x="0" y="0" width="${W}" height="${H}" fill="url(#chart-fade-${n})"/></mask>`,
		);
		parts.push(
			`<path class="chart-area" d="${path(line.points)} L${r(px(last[0]))} ${plot.bottom} L${r(px(first[0]))} ${plot.bottom} Z" fill="url(#chart-line-${n})" mask="url(#chart-mask-${n})"/>`,
			`<path class="chart-line" d="${path(line.points)}" stroke="url(#chart-line-${n})"/>`,
			...line.points.map(
				(p) =>
					`<circle class="chart-dot" cx="${r(px(p[0]))}" cy="${r(py(p[1]))}" r="3.4" stroke="url(#chart-line-${n})"/>`,
			),
		);
	} else {
		if (spec.band) {
			const top = spec.series[spec.band.from] as Series;
			const bottom = spec.series[spec.band.to] as Series;
			const xs = [
				...new Set([...top.points, ...bottom.points].map((p) => p[0])),
			].sort((a, b) => a - b);
			const upper = xs.map((v): Point => [v, valueAt(top.points, v)]);
			const lower = xs
				.map((v): Point => [v, valueAt(bottom.points, v)])
				.reverse();
			parts.push(
				`<path class="chart-band" d="${path(upper)} ${lower.map((p) => `L${r(px(p[0]))} ${r(py(p[1]))}`).join(" ")} Z" fill="${top.color}"/>`,
			);
			if (spec.band.text) {
				const mid = xs[Math.floor(xs.length / 2)] as number;
				const at = (Math.max(...xs) + mid) / 2;
				parts.push(
					`<text class="chart-band-label" x="${r(px(at))}" y="${r((py(valueAt(top.points, at)) + py(valueAt(bottom.points, at))) / 2 + 5)}" text-anchor="middle">${escapeHtml(spec.band.text)}</text>`,
				);
			}
		}
		for (const line of spec.series) {
			parts.push(
				`<path class="chart-line flat" d="${path(line.points)}" stroke="${line.color}"/>`,
			);
			if (line.name) {
				// At the line's end unless the post names a spot (labelAt): over the
				// line and ending there, or, with "below", under it and starting there,
				// so a rising line runs away from the text either way.
				const at = line.labelAt ?? (line.points.at(-1) as Point)[0];
				const lineY = py(valueAt(line.points, at));
				parts.push(
					`<text class="chart-series-label" x="${r(line.below ? px(at) + 6 : px(at) - 6)}" y="${r(line.below ? lineY + 22 : lineY - 12)}" text-anchor="${line.below ? "start" : "end"}" fill="${line.color}">${escapeHtml(line.name)}</text>`,
				);
			}
		}
	}

	for (const l of spec.labels) {
		const line = spec.series[l.series] as Series;
		const at = py(valueAt(line.points, l.x));
		if (!spec.gradient)
			parts.push(
				`<circle class="chart-dot" cx="${r(px(l.x))}" cy="${r(at)}" r="3.6" stroke="${line.color}"/>`,
			);
		// Up and to the left of the line, so it never runs through the text; the
		// first point's label goes to the right, inside the plot, higher above a line
		// that rises from it so the line passes under the text.
		const first = l.x <= (line.points[0] as Point)[0];
		const rises =
			first &&
			(line.points[1]?.[1] ?? -Infinity) > (line.points[0] as Point)[1];
		parts.push(
			`<text class="chart-label${l.bold ? " strong" : ""}" x="${r(px(l.x) + (first ? 8 : -9))}" y="${r(rises ? at - 24 : at - 10)}" text-anchor="${first ? "start" : "end"}">${escapeHtml(l.text)}</text>`,
		);
	}

	if (y.label)
		parts.push(
			`<text class="chart-axis-title" transform="translate(24 ${r((plot.top + plot.bottom) / 2)}) rotate(-90)" text-anchor="middle">${escapeHtml(y.label)}</text>`,
		);
	if (x.label)
		parts.push(
			`<text class="chart-axis-title" x="${r((plot.left + plot.right) / 2)}" y="${plot.bottom + 50}" text-anchor="middle">${escapeHtml(x.label)}</text>`,
		);
	return figure(spec, H, defs, parts);
}
