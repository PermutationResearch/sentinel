import { readFile } from "node:fs/promises";
import { extname, resolve } from "node:path";
import type { Context } from "hono";
import type { HonoEnv } from "../types.js";

const DEFAULT_ASSET_DIR = "./models/veilstream-browser/public";
const ASSET_NAME_RE = /^[A-Za-z0-9._-]+$/;

const CONTENT_TYPES: Record<string, string> = {
	".json": "application/json; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8",
	".onnx": "application/octet-stream",
	".txt": "text/plain; charset=utf-8",
	".wasm": "application/wasm",
};

export async function serveVeilStreamModelAsset(c: Context<HonoEnv>) {
	const filename = c.req.param("filename");
	if (!filename || !ASSET_NAME_RE.test(filename)) {
		return c.json({ error: "Invalid model asset filename" }, 400);
	}

	const dir = resolve(
		process.env.VEILSTREAM_MODEL_ASSET_DIR ?? DEFAULT_ASSET_DIR,
	);
	const path = resolve(dir, filename);
	if (!path.startsWith(`${dir}/`) && path !== dir) {
		return c.json({ error: "Invalid model asset path" }, 400);
	}

	const ext = extname(filename).toLowerCase();
	const contentType = CONTENT_TYPES[ext];
	if (!contentType) {
		return c.json({ error: "Unsupported model asset type" }, 415);
	}

	try {
		const body = await readFile(path);
		return c.body(body, 200, {
			"Cache-Control": "public, max-age=31536000, immutable",
			"Content-Type": contentType,
			"Cross-Origin-Resource-Policy": "same-origin",
			"X-Content-Type-Options": "nosniff",
		});
	} catch {
		return c.json({ error: "Model asset not found" }, 404);
	}
}
