import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("configured private listener binds only to loopback", {
	timeout: 45_000,
}, async () => {
	const dir = await mkdtemp(join(tmpdir(), "sentinel-listen-test-"));
	const probe = createServer();
	probe.listen(0, "127.0.0.1");
	await once(probe, "listening");
	const address = probe.address();
	assert.ok(address && typeof address !== "string");
	const port = address.port;
	await new Promise<void>((resolveClose, reject) =>
		probe.close((error) => (error ? reject(error) : resolveClose())),
	);
	const guard = join(dir, "guard.mjs");
	await writeFile(
		guard,
		`import net from "node:net"; const listen = net.Server.prototype.listen;\n` +
			`net.Server.prototype.listen = function (...args) {\n` +
			` if (args[0] === Number(process.env.PORT) && args[1] !== "127.0.0.1") throw new Error("unsafe listener");\n` +
			` return listen.apply(this, args);\n};\n`,
	);
	const tsx = pathToFileURL(
		join(root, "node_modules/tsx/dist/loader.mjs"),
	).href;
	const child = spawn(
		process.execPath,
		[
			"--import",
			tsx,
			"--import",
			pathToFileURL(guard).href,
			join(root, "src/index.ts"),
		],
		{
			cwd: dir,
			stdio: "ignore",
			env: {
				PATH: process.env.PATH,
				HOME: dir,
				DEV_MODE: "true",
				SENTINEL_LISTEN_HOST: "127.0.0.1",
				PORT: String(port),
				BASE_URL: `http://127.0.0.1:${port}`,
				REPUTATION_BACKEND: "offchain",
				PRIVY_ENABLED: "false",
				REPORTS_ENABLED: "false",
				ADMIN_API_KEY: "isolated-local-test-only-key-00000000",
			},
		},
	);
	try {
		let ready = false;
		for (let attempt = 0; attempt < 250; attempt++) {
			assert.equal(
				child.exitCode,
				null,
				"Sentinel exited before opening a safe listener",
			);
			try {
				const response = await fetch(`http://127.0.0.1:${port}/health`, {
					signal: AbortSignal.timeout(500),
				});
				if (response.ok) {
					ready = true;
					break;
				}
			} catch {
				// The child is still starting.
			}
			await new Promise((resolveWait) => setTimeout(resolveWait, 100));
		}
		assert.ok(ready, "Sentinel did not become ready on loopback");
	} finally {
		if (child.exitCode === null && child.signalCode === null) {
			child.kill("SIGTERM");
			await once(child, "exit");
		}
		await rm(dir, { recursive: true, force: true });
	}
});
