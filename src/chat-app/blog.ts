/**
 * The chat's blog: an index and one page per post, served under /chat/blog.
 *
 * Posts are Markdown files in content/chat-blog, embedded into
 * blog-content.generated.ts by scripts/build-chat-blog.ts (the deployed image
 * keeps only compiled code). The renderer here is deliberately small: it
 * escapes every character of HTML in a post and links only to web pages or to
 * paths on this site, so a post can never inject markup or script.
 *
 * The pages follow the owner's reference (a long-form case study page): one
 * centred 616px column on a light grey page, light-weight type with wide
 * tracking, and hairline rules that run from the column to the right edge.
 * The reference's typefaces are commercial; Geist and Geist Mono (SIL OFL,
 * assets/chat-fonts) stand in and can be swapped for licensed files.
 */

import { renderChart } from "./blog-chart.js";

export type BlogPost = {
	slug: string;
	title: string;
	/** ISO date, YYYY-MM-DD. */
	date: string;
	author: string;
	summary: string;
	markdown: string;
};

const ENTITIES: Record<string, string> = {
	"&": "&amp;",
	"<": "&lt;",
	">": "&gt;",
	'"': "&quot;",
	"'": "&#39;",
};

export function escapeHtml(text: string): string {
	return text.replace(/[&<>"']/g, (char) => ENTITIES[char] as string);
}

/** A web page (http or https) or a path on this site; anything else is no link. */
export function safeHref(raw: string): string | null {
	if (raw.startsWith("/") && !raw.startsWith("//")) return raw;
	try {
		const url = new URL(raw);
		return url.protocol === "https:" || url.protocol === "http:"
			? url.toString()
			: null;
	} catch {
		return null;
	}
}

const INLINE =
	/(`[^`]+`)|(\*\*[^*]+\*\*)|(\*[^*\n]+\*)|(\[[^\]]+\]\([^)\s]+\))/g;

function inline(text: string): string {
	let out = "";
	let last = 0;
	for (const match of text.matchAll(INLINE)) {
		const [whole, code, bold, italic, link] = match;
		const at = match.index ?? 0;
		out += escapeHtml(text.slice(last, at));
		if (code) out += `<code>${escapeHtml(code.slice(1, -1))}</code>`;
		else if (bold) out += `<strong>${inline(bold.slice(2, -2))}</strong>`;
		else if (italic) out += `<em>${inline(italic.slice(1, -1))}</em>`;
		else if (link) {
			const parts = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(link);
			const label = parts?.[1] ?? link;
			const href = parts ? safeHref(parts[2] as string) : null;
			out += href
				? `<a href="${escapeHtml(href)}"${href.startsWith("/") ? "" : ' rel="noreferrer"'}>${inline(label)}</a>`
				: inline(label);
		}
		last = at + whole.length;
	}
	return out + escapeHtml(text.slice(last));
}

/** Headings (## and ###), paragraphs, lists, quotes, fenced code and ```chart blocks (blog-chart.ts). */
export function renderMarkdown(markdown: string): string {
	const lines = markdown.replace(/\r\n?/g, "\n").split("\n");
	const out: string[] = [];
	let paragraph: string[] = [];
	let charts = 0;
	const flush = () => {
		if (paragraph.length) out.push(`<p>${inline(paragraph.join(" "))}</p>`);
		paragraph = [];
	};
	for (let i = 0; i < lines.length; i++) {
		const line = lines[i] as string;
		if (line.startsWith("```")) {
			flush();
			const lang = line.slice(3).trim();
			const code: string[] = [];
			for (i++; i < lines.length && !lines[i]?.startsWith("```"); i++)
				code.push(lines[i] as string);
			if (lang === "chart") out.push(renderChart(code.join("\n"), ++charts));
			else out.push(`<pre><code>${escapeHtml(code.join("\n"))}</code></pre>`);
			continue;
		}
		const heading = /^(#{2,3})\s+(.*)$/.exec(line);
		if (heading) {
			flush();
			const level = (heading[1] as string).length;
			out.push(`<h${level}>${inline(heading[2] as string)}</h${level}>`);
			continue;
		}
		const bullet = /^\s*[-*]\s+(.*)$/;
		const number = /^\s*\d+[.)]\s+(.*)$/;
		const kind = bullet.test(line) ? bullet : number.test(line) ? number : null;
		if (kind) {
			flush();
			const items: string[] = [];
			while (i < lines.length && kind.test(lines[i] as string)) {
				items.push(
					`<li>${inline((kind.exec(lines[i] as string) as RegExpExecArray)[1] as string)}</li>`,
				);
				i++;
			}
			i--;
			const tag = kind === bullet ? "ul" : "ol";
			out.push(`<${tag}>${items.join("")}</${tag}>`);
			continue;
		}
		if (line.startsWith(">")) {
			flush();
			const quote: string[] = [];
			while (i < lines.length && (lines[i] as string).startsWith(">")) {
				quote.push((lines[i] as string).replace(/^>\s?/, ""));
				i++;
			}
			i--;
			out.push(`<blockquote><p>${inline(quote.join(" "))}</p></blockquote>`);
			continue;
		}
		if (line.trim() === "") flush();
		else paragraph.push(line.trim());
	}
	flush();
	return out.join("\n");
}

/** "November 21, 2026", read as a calendar date (no time zone shift). */
export function blogDate(iso: string): string {
	return new Date(`${iso}T12:00:00Z`).toLocaleDateString("en-US", {
		year: "numeric",
		month: "long",
		day: "numeric",
		timeZone: "UTC",
	});
}

function page(title: string, nav: { href: string }, body: string): string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="/chat/blog.css">
</head>
<body>
<nav class="blog-nav"><a href="${escapeHtml(nav.href)}"><span class="nav-mark" aria-hidden="true"></span>Return</a><a class="here" href="/chat/blog" aria-current="page"><span class="nav-dot" aria-hidden="true"></span>Blogs</a></nav>
<main class="blog">
${body}
</main>
</body>
</html>
`;
}

export function blogIndexHtml(
	posts: readonly BlogPost[],
	name: string,
): string {
	const sorted = [...posts].sort((a, b) => b.date.localeCompare(a.date));
	const entries = sorted
		.map(
			(post) => `<article class="entry">
<div class="rule"></div>
<h2><a href="/chat/blog/${escapeHtml(post.slug)}">${escapeHtml(post.title)}</a></h2>
<p class="byline">${escapeHtml(post.author)} on ${escapeHtml(blogDate(post.date))}.</p>
<p>${inline(post.summary)}</p>
</article>`,
		)
		.join("\n");
	return page(
		`${name} › Blog`,
		{ href: "/chat" },
		`<h1>Blog</h1>
<div class="double-rule"></div>
<p class="byline">Notes from ${escapeHtml(name)}.</p>
${entries || '<p class="byline">No posts yet.</p>'}`,
	);
}

export function blogPostHtml(post: BlogPost, name: string): string {
	return page(
		`${name} › ${post.title}`,
		{ href: "/chat/blog" },
		`<article class="post">
<h1>${escapeHtml(post.title)}</h1>
<div class="double-rule"></div>
<p class="byline">${escapeHtml(post.author)} on ${escapeHtml(blogDate(post.date))}.</p>
${renderMarkdown(post.markdown).replace(/<h2>/g, '<div class="rule"></div>\n<h2>')}
</article>`,
	);
}

/** The licensed reference typefaces, when their files are in assets/chat-fonts. */
export type BlogFonts = { formaBanner: boolean; formaDeck: boolean };

const FORMA_FACES = {
	formaBanner:
		'@font-face{font-family:"Forma DJR Banner";src:url(/chat/fonts/forma-banner.woff2) format("woff2");font-weight:100 900;font-style:normal;font-display:swap}\n',
	formaDeck:
		'@font-face{font-family:"Forma DJR Deck";src:url(/chat/fonts/forma-deck.woff2) format("woff2");font-weight:100 900;font-style:normal;font-display:swap}\n',
};

/** The stylesheet: Forma DJR where its licensed files are embedded, Geist otherwise. */
export function blogCss(fonts: BlogFonts, localFaces = ""): string {
	// Forma is narrow, so it takes the reference's wider tracking; the fallbacks keep a tighter one.
	const forma = fonts.formaBanner || fonts.formaDeck || localFaces !== "";
	return (
		(fonts.formaBanner ? FORMA_FACES.formaBanner : "") +
		(fonts.formaDeck ? FORMA_FACES.formaDeck : "") +
		localFaces +
		BLOG_CSS +
		(forma ? ":root{--track:.04em}\n" : "")
	);
}

/** One column of 616px; rules run from it to the right edge (50vw + 308px). Headings and bylines use the Banner
 *  face, body text the Deck face, as the reference does; both fall back to Geist. */
const BLOG_CSS = `@font-face{font-family:"Geist";src:url(/chat/fonts/geist.woff2) format("woff2");font-weight:100 900;font-style:normal;font-display:swap}
@font-face{font-family:"Geist Mono";src:url(/chat/fonts/geist-mono.woff2) format("woff2");font-weight:100 900;font-style:normal;font-display:swap}
:root{--track:.01em;--heading:"Forma DJR Banner","Helvetica Neue","Geist",ui-sans-serif,system-ui,sans-serif;--body:"Forma DJR Deck","Helvetica Neue","Geist",ui-sans-serif,system-ui,sans-serif;--page:#e3e3e3;--ink:rgba(0,0,0,.8);--soft:rgba(0,0,0,.6);--rule:rgba(0,0,0,.16);--column:616px}
*{box-sizing:border-box}
html{background:var(--page)}
body{margin:0;overflow-x:hidden;background:var(--page);color:#000;font-family:var(--body);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
.blog-nav{font-family:var(--heading);display:flex;justify-content:center;gap:28px;padding:30px 16px 0;font-size:18px;font-weight:360;letter-spacing:calc(var(--track) + .03em)}
.blog-nav a{color:var(--soft);text-decoration:none}
.blog-nav a:hover{color:#000}
.blog-nav a.here{color:#000}
.nav-mark{display:inline-block;width:0;height:0;margin-right:.45em;border-top:.27em solid transparent;border-bottom:.27em solid transparent;border-right:.42em solid rgba(0,0,0,.3);vertical-align:.14em}
.nav-dot{display:inline-block;width:.38em;height:.38em;margin-right:.45em;border-radius:50%;background:currentColor;vertical-align:.14em}
.blog{width:min(var(--column),calc(100vw - 32px));margin:0 auto;padding:72px 0 140px}
h1,h2{margin:0;font-family:var(--heading);font-size:28px;line-height:32px;font-weight:300;letter-spacing:var(--track);color:var(--ink)}
h2{margin:0 0 30px}
h2 a{color:inherit;text-decoration:none}
h2 a:hover{color:#000}
h3{margin:0 0 29px;font-size:23px;line-height:29px;font-weight:400;letter-spacing:-.01em;color:var(--ink)}
.double-rule{width:calc(50vw + var(--column) / 2);height:4px;margin:14px 0 12px;border-top:1px solid var(--rule);border-bottom:1px solid var(--rule)}
.rule{width:calc(50vw + var(--column) / 2);height:1px;margin:64px 0 14px;background:var(--rule)}
.byline{margin:0 0 40px;font-family:var(--heading);font-size:23px;line-height:29px;font-weight:300;letter-spacing:var(--track);color:var(--soft)}
p,li{font-size:23px;line-height:29px;font-weight:300;letter-spacing:var(--track);color:var(--soft)}
p,li{text-align:justify;hyphens:auto}
p{margin:0 0 29px}
ul,ol{margin:0 0 29px;padding-left:1.1em}
li{margin:0 0 8px}
a{color:rgba(0,0,0,.85);text-decoration:none}
a:hover{text-decoration:underline;text-underline-offset:3px}
strong{font-weight:400;color:var(--ink)}
blockquote{margin:0 0 26px;padding-left:18px;border-left:1px solid var(--rule)}
code{font-family:"Geist Mono",ui-monospace,monospace;font-size:.82em;letter-spacing:0}
pre{margin:0 0 26px;padding:16px 18px;overflow-x:auto;background:rgba(0,0,0,.04);border:1px solid var(--rule)}
pre code{font-size:15px;line-height:22px;color:var(--ink)}
.entry .rule{margin-top:40px}
.entry h2{margin-bottom:14px}
.entry .byline{margin-bottom:14px}
.chart{margin:8px 0 34px;background:#ececec;border:1px solid rgba(0,0,0,.08);border-radius:4px}
.chart svg{display:block;width:100%;height:auto}
.chart text{font-family:var(--heading);letter-spacing:var(--track)}
.chart-title{font-size:22px;fill:rgba(0,0,0,.82)}
.chart-subtitle{font-size:13.5px;fill:rgba(0,0,0,.5)}
.chart-grid{stroke:rgba(0,0,0,.08);stroke-width:1}
.chart-axis{stroke:rgba(0,0,0,.35);stroke-width:1}
.chart-tick{font-size:13px;fill:rgba(0,0,0,.55)}
.chart-area{opacity:.24}
.chart-line{fill:none;stroke-width:3.5;stroke-linecap:round;stroke-linejoin:round}
.chart-dot{fill:#fff;stroke-width:1.6}
.chart-label{font-size:14px;fill:rgba(0,0,0,.72)}
.chart-label.strong{font-weight:600;fill:rgba(0,0,0,.85)}
.chart-axis-title{font-size:15px;fill:rgba(0,0,0,.65)}
.chart-caption{font-size:11.5px;fill:rgba(0,0,0,.45)}
.chart-error{color:#b42318}
.chart-line.flat{stroke-width:3}
.chart-band{opacity:.14}
.chart-band-label{font-size:13px;fill:rgba(0,0,0,.5)}
.chart-marker{stroke:rgba(0,0,0,.45);stroke-width:1;stroke-dasharray:2 3}
.chart-marker-label{font-size:12px;fill:rgba(0,0,0,.5)}
.chart-series-label{font-size:15px;font-weight:500}
.chart-group{font-size:15px;font-weight:500;fill:rgba(0,0,0,.85)}
.chart-row-label{font-size:11px;fill:rgba(0,0,0,.6)}
.chart-bar.neg{fill:rgba(0,0,0,.35)}
.chart-whisker{stroke:rgba(0,0,0,.6);stroke-width:1}
.chart-end{fill:#fff;stroke:rgba(0,0,0,.7);stroke-width:1.2}
.chart-value{font-size:12px;fill:rgba(0,0,0,.75)}
@media (max-width:700px){.blog{padding-top:48px}.double-rule,.rule{width:100%}h1,h2{font-size:22px;line-height:24px}p,li,.byline{font-size:18px;line-height:24px}p,li{text-align:left}.blog-nav{font-size:16px}}
`;
