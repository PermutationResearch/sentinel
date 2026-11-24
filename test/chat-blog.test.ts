import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { buildChatBlogModule } from "../scripts/build-chat-blog.js";
import {
	type BlogPost,
	blogCss,
	blogIndexHtml,
	blogPostHtml,
	renderMarkdown,
	safeHref,
} from "../src/chat-app/blog.js";
import { CHART_ERROR_CLASS, renderChart } from "../src/chat-app/blog-chart.js";
import { BLOG_POSTS } from "../src/chat-app/blog-content.generated.js";

const chartSpec = {
	title: "Total <throughput>",
	subtitle: "tokens per second",
	x: { label: "streams", scale: "log2", ticks: [1, 2, 4, 8] },
	y: { max: 1000, step: 250 },
	points: [
		[1, 100],
		[2, 220],
		[4, 480],
		[8, 900],
	],
	labels: [{ x: 8, text: "900 tok/s", bold: true }],
	caption: "example data",
};

test("a chart block draws a static SVG: line, dots, labels, escaped text", () => {
	const html = renderChart(JSON.stringify(chartSpec));
	assert.ok(html.startsWith('<figure class="chart">'), html.slice(0, 80));
	assert.equal(html.match(/<circle /g)?.length, 4, "one dot per point");
	assert.ok(html.includes("Total &lt;throughput&gt;"), "the title is escaped");
	assert.ok(
		!html.includes("<throughput>"),
		"no raw tag from the spec reaches the page",
	);
	assert.ok(html.includes('class="chart-label strong"'), "a bold label");
	assert.ok(
		!/<script|\sstyle=|\son\w+=/i.test(html),
		"no script, inline style or handlers",
	);
	assert.ok(html.includes(">1,000<"), "grid values use thousands separators");
});

test("a chart that cannot be drawn says why, and two charts never share ids", () => {
	for (const [raw, why] of [
		["{not json", /not valid JSON/],
		[JSON.stringify({ ...chartSpec, points: [[1, 1]] }), /at least two/],
		[
			JSON.stringify({ ...chartSpec, y: { max: 1000, step: 1 } }),
			/more than 12 grid lines/,
		],
	] as const) {
		const html = renderChart(raw);
		assert.ok(html.includes(`class="${CHART_ERROR_CLASS}"`), raw);
		assert.match(html, why);
	}
	const two = renderMarkdown(
		`\`\`\`chart\n${JSON.stringify(chartSpec)}\n\`\`\`\n\n\`\`\`chart\n${JSON.stringify(chartSpec)}\n\`\`\``,
	);
	assert.ok(
		two.includes('id="chart-line-1"') && two.includes('id="chart-line-2"'),
		"ids are numbered per page",
	);
});

test("several flat lines: band, markers, series names and money ticks", () => {
	const html = renderChart(
		JSON.stringify({
			title: "Monthly cost",
			x: { label: "subagents", ticks: [0, 64, 128, 192, 256] },
			y: {
				max: 40000,
				step: 10000,
				prefix: "$",
				compact: true,
				label: "per month",
			},
			series: [
				{
					name: "Hosted <api>",
					points: [
						[0, 0],
						[256, 37400],
					],
				},
				{
					name: "Your station",
					color: "#e11d74",
					points: [
						[0, 163],
						[256, 163],
					],
				},
			],
			band: { from: 0, to: 1, text: "what the station saves" },
			markers: [{ x: 32, text: "32-agent swarm" }],
			labels: [{ x: 32, series: 0, text: "$4.7k/mo" }],
		}),
	);
	assert.equal(
		html.match(/class="chart-line flat"/g)?.length,
		2,
		"one line per series",
	);
	assert.ok(
		html.includes('class="chart-band"'),
		"a band between the two lines",
	);
	assert.ok(
		html.includes('class="chart-marker"') && html.includes("32-agent swarm"),
		"a dotted marker with its label",
	);
	assert.ok(
		html.includes(">$40k<") && html.includes(">$10k<"),
		"compact money ticks",
	);
	assert.ok(html.includes('stroke="#e11d74"'), "a series keeps its own colour");
	assert.ok(
		html.includes("Hosted &lt;api&gt;") && !html.includes("<api>"),
		"series names are escaped",
	);
	assert.ok(html.includes("rotate(-90)"), "the y title is rotated");
	const under = renderChart(
		JSON.stringify({
			x: { ticks: [0, 10] },
			y: { max: 10, step: 5 },
			series: [
				{
					name: "Lower",
					below: true,
					points: [
						[0, 0],
						[10, 5],
					],
				},
			],
		}),
	);
	assert.match(
		under,
		/text-anchor="start" fill="#1f3a5f">Lower</,
		"a name set below its line starts at its spot and runs right, away from a rising line",
	);
	for (const bad of [
		{ series: [] },
		{
			series: [
				{
					points: [
						[0, 1],
						[1, 2],
					],
				},
			],
			band: { from: 0, to: 0 },
		},
		{
			series: [
				{
					points: [
						[0, 1],
						[1, 2],
					],
					color: "red;x",
				},
			],
			labels: [{ x: 0, text: "a", series: 3 }],
		},
	])
		assert.ok(
			renderChart(
				JSON.stringify({
					x: { ticks: [0, 1] },
					y: { max: 2, step: 1 },
					...bad,
				}),
			).includes(CHART_ERROR_CLASS),
			JSON.stringify(bad),
		);
});

test("grouped bars: one bar per row, grey below 0, whiskers and signed values", () => {
	const html = renderChart(
		JSON.stringify({
			title: "Speed against upstream",
			x: { ticks: [0, 10, 20, 30, 40], suffix: "%", signed: true, decimals: 1 },
			groups: [
				{
					name: "DGX <Spark>",
					rows: [
						{ label: "follow-up turn", value: 22.2, range: [17, 27.5] },
						{ label: "served, 2-16 streams", value: 14.1 },
					],
				},
				{ name: "M2 Ultra", rows: [{ label: "mixed prompts", value: -5 }] },
			],
		}),
	);
	assert.equal(html.match(/<rect class="chart-bar/g)?.length, 3, "a bar a row");
	assert.equal(
		html.match(/class="chart-bar neg"/g)?.length,
		1,
		"only the negative row is grey",
	);
	assert.equal(
		html.match(/class="chart-whisker"/g)?.length,
		1,
		"a whisker only where a range is given",
	);
	assert.equal(html.match(/class="chart-end"/g)?.length, 2, "a dot each end");
	assert.ok(
		html.includes(">+22.2%<") &&
			html.includes(">+14.1%<") &&
			html.includes(">-5.0%<"),
		"values carry their sign",
	);
	const gridAt = (cls: string) =>
		Number(html.match(new RegExp(`class="${cls}" x1="([\\d.]+)"`))?.[1]);
	const negBar = Number(html.match(/class="chart-bar neg" x="([\d.]+)"/)?.[1]);
	assert.ok(
		gridAt("chart-axis") - negBar > 4,
		"the axis widens below 0 so the negative bar shows its length",
	);
	assert.ok(html.includes(">+40%<") && html.includes(">0%<"), "axis ticks");
	assert.ok(
		html.includes("DGX &lt;Spark&gt;") && !html.includes("<Spark>"),
		"group names are escaped",
	);
	for (const [bad, why] of [
		[{ x: { ticks: [10, 20] } }, /reach 0/],
		[
			{ groups: [{ rows: [{ label: "x".repeat(47), value: 1 }] }] },
			/at most 46/,
		],
		[{ groups: [{ rows: [{ value: 1, range: [3, 2] }] }] }, /range is/],
		[
			{
				groups: [0, 1, 2].map(() => ({
					rows: Array.from({ length: 6 }, () => ({ value: 1 })),
				})),
			},
			/at most 16 rows/,
		],
	] as const) {
		const out = renderChart(
			JSON.stringify({
				x: { ticks: [0, 10] },
				groups: [{ rows: [{ value: 1 }] }],
				...bad,
			}),
		);
		assert.ok(out.includes(CHART_ERROR_CLASS), JSON.stringify(bad));
		assert.match(out, why);
	}
});

test("Forma DJR is used only when its licensed files are embedded", () => {
	const without = blogCss({ formaBanner: false, formaDeck: false });
	assert.ok(
		!without.includes('@font-face{font-family:"Forma DJR'),
		"no Forma face without its file",
	);
	assert.ok(
		without.includes('"Forma DJR Banner","Helvetica Neue","Geist"'),
		"Helvetica Neue, then Geist, stand in",
	);
	const withForma = blogCss({ formaBanner: true, formaDeck: true });
	assert.ok(
		withForma.includes("/chat/fonts/forma-banner.woff2") &&
			withForma.includes("/chat/fonts/forma-deck.woff2"),
	);
});

const post: BlogPost = {
	slug: "a-post",
	title: "A <post> & more",
	date: "2026-11-21",
	author: "Private Chat",
	summary: "Short.",
	markdown: "## Section\n\nText with **bold**.",
};

test("a post cannot inject markup or script", () => {
	const html = renderMarkdown(
		'Hello <script>alert(1)</script> <img src=x onerror="alert(2)">\n\n## <b>Head</b>\n\n- <i>item</i>',
	);
	assert.ok(!/<script|<img|<b>|<i>/i.test(html), `raw tags survived: ${html}`);
	assert.ok(
		html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"),
		"tags show as text",
	);
});

test("links go only to web pages or paths on this site", () => {
	assert.equal(safeHref("https://example.com/a"), "https://example.com/a");
	assert.equal(safeHref("/chat/blog"), "/chat/blog");
	for (const bad of [
		"javascript:alert(1)",
		"//evil.example",
		"data:text/html,x",
		"mailto:a@b.c",
	])
		assert.equal(safeHref(bad), null, bad);
	const html = renderMarkdown(
		"[ok](https://example.com) and [bad](javascript:alert(1))",
	);
	assert.ok(
		html.includes('<a href="https://example.com/" rel="noreferrer">ok</a>'),
		html,
	);
	assert.ok(
		!html.includes("javascript:"),
		"the unsafe link is dropped, its label kept",
	);
});

test("blocks render: headings, lists, quotes and code", () => {
	const html = renderMarkdown(
		"## Two\n\n### Three\n\n- a\n- b\n\n1. one\n\n> said\n\n```\nx < y\n```",
	);
	assert.ok(
		html.includes("<h2>Two</h2>") && html.includes("<h3>Three</h3>"),
		html,
	);
	assert.ok(html.includes("<ul><li>a</li><li>b</li></ul>"), html);
	assert.ok(html.includes("<ol><li>one</li></ol>"), html);
	assert.ok(html.includes("<blockquote><p>said</p></blockquote>"), html);
	assert.ok(html.includes("<pre><code>x &lt; y</code></pre>"), html);
});

test("blog pages load their own stylesheet and nothing inline", () => {
	for (const html of [
		blogIndexHtml([post], "Private Chat"),
		blogPostHtml(post, "Private Chat"),
	]) {
		assert.ok(html.includes('<link rel="stylesheet" href="/chat/blog.css">'));
		assert.ok(
			!/<script|<style|\sstyle=/i.test(html),
			"the chat's policy forbids inline code and styles",
		);
		assert.ok(
			html.includes("A &lt;post&gt; &amp; more"),
			"the title is escaped",
		);
	}
});

test("the embedded posts and fonts match content/ and assets/", () => {
	const current = readFileSync(
		new URL("../src/chat-app/blog-content.generated.ts", import.meta.url),
		"utf8",
	);
	assert.equal(
		current,
		buildChatBlogModule(),
		"run npx tsx scripts/build-chat-blog.ts",
	);
	assert.ok(BLOG_POSTS.length > 0, "at least one post is published");
});

test("local Forma files load only from the folder given, and only the expected names", async () => {
	const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
	const { tmpdir } = await import("node:os");
	const { join } = await import("node:path");
	const { localBlogFonts } = await import(
		"../src/chat-app/blog-local-fonts.js"
	);
	assert.deepEqual(localBlogFonts(null).files.size, 0, "no folder, no fonts");
	const dir = mkdtempSync(join(tmpdir(), "blog-fonts-"));
	try {
		writeFileSync(join(dir, "FormaDJRDeck-Light-Testing.otf"), "x");
		writeFileSync(join(dir, "other.otf"), "x");
		const fonts = localBlogFonts(dir);
		assert.deepEqual(
			[...fonts.files.keys()],
			["FormaDJRDeck-Light-Testing.otf"],
			"only the known faces",
		);
		assert.ok(
			fonts.css.includes('font-family:"Forma DJR Deck"') &&
				fonts.css.includes("font-weight:300"),
		);
		assert.ok(
			blogCss({ formaBanner: false, formaDeck: false }, fonts.css).includes(
				":root{--track:.04em}",
			),
			"Forma takes the reference tracking",
		);
		assert.ok(
			!blogCss({ formaBanner: false, formaDeck: false }).includes(
				"--track:.04em",
			),
			"the fallbacks keep the tighter tracking",
		);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
