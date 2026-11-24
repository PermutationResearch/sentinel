/**
 * Development only: the owner's personal-use copy of Forma DJR, read from the
 * dev data folder (data/dev-chat/fonts, git-ignored) so the blog can be seen in
 * its intended typeface on the owner's machine. Those files are licensed for
 * personal use only, so they never enter the repo or the build, and the server
 * reads them only in development mode (see the CHAT_BLOG_LOCAL_FONTS setting in
 * src/index.ts). A public site needs a web licence's files instead, which
 * scripts/build-chat-blog.ts embeds from assets/chat-fonts.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const FACES = [
	{
		file: "FormaDJRDeck-Light-Testing.otf",
		family: "Forma DJR Deck",
		weight: 300,
	},
	{
		file: "FormaDJRDeck-Regular-Testing.otf",
		family: "Forma DJR Deck",
		weight: 400,
	},
	{
		file: "FormaDJRDeck-Medium-Testing.otf",
		family: "Forma DJR Deck",
		weight: 500,
	},
	{
		file: "FormaDJRBanner-Light-Testing.otf",
		family: "Forma DJR Banner",
		weight: 300,
	},
	{
		file: "FormaDJRBanner-Regular-Testing.otf",
		family: "Forma DJR Banner",
		weight: 400,
	},
];

export type LocalBlogFonts = {
	/** @font-face rules for the files found, served from /chat/fonts/local/. */
	css: string;
	/** Served name → file contents. */
	files: Map<string, Buffer>;
};

/** Reads the faces present in `dir`; none when `dir` is null or empty. */
export function localBlogFonts(dir: string | null): LocalBlogFonts {
	const files = new Map<string, Buffer>();
	let css = "";
	if (!dir) return { css, files };
	for (const face of FACES) {
		const path = join(dir, face.file);
		if (!existsSync(path)) continue;
		files.set(face.file, readFileSync(path));
		css += `@font-face{font-family:"${face.family}";src:url(/chat/fonts/local/${face.file}) format("opentype");font-weight:${face.weight};font-style:normal;font-display:swap}\n`;
	}
	return { css, files };
}
