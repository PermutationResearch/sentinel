import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import test from "node:test";
import {
	BUNDLE,
	buildPrivateChatCli,
} from "../scripts/build-private-chat-package.js";
import { VERSION } from "../src/private-chat-proxy/version.js";

const manifest = JSON.parse(
	readFileSync(
		new URL("../packages/private-chat/package.json", import.meta.url),
		"utf8",
	),
) as {
	version: string;
	bin: Record<string, string>;
	files: string[];
	dependencies: Record<string, string>;
};
const root = JSON.parse(
	readFileSync(new URL("../package.json", import.meta.url), "utf8"),
) as { dependencies: Record<string, string> };

test("the committed package bundle is what the helper's source builds today", async () => {
	assert.equal(
		readFileSync(BUNDLE, "utf8"),
		await buildPrivateChatCli(),
		"run npx tsx scripts/build-private-chat-package.ts",
	);
	assert.ok(statSync(BUNDLE).mode & 0o111, "the command is executable");
});

test("the package names the same version and verifier the repository tests", () => {
	assert.equal(manifest.version, VERSION);
	assert.equal(manifest.bin["private-chat"], "bin/private-chat.mjs");
	assert.ok(manifest.files.includes("bin"));
	assert.deepEqual(Object.keys(manifest.dependencies), ["@phala/aci-verifier"]);
	assert.equal(
		manifest.dependencies["@phala/aci-verifier"],
		root.dependencies["@phala/aci-verifier"],
		"users get the verifier version these tests ran against",
	);
});

test("the built command answers help and version, and refuses to run unconfigured", () => {
	const run = (...args: string[]) =>
		spawnSync(process.execPath, [BUNDLE, ...args], {
			encoding: "utf8",
			env: { PATH: process.env.PATH ?? "" },
		});
	const version = run("--version");
	assert.equal(version.status, 0);
	assert.equal(version.stdout.trim(), VERSION);
	assert.match(
		run("help").stdout,
		/private-chat mcp[\s\S]*private-chat proxy[\s\S]*private-chat check/,
	);
	assert.equal(run().status, 1, "no command prints help and fails");
	const unknown = run("serve");
	assert.equal(unknown.status, 1);
	assert.match(unknown.stderr, /Unknown command: serve/);
	const bare = run("mcp");
	assert.equal(bare.status, 1);
	assert.match(bare.stderr, /PRIVATE_CHAT_URL/);
	assert.equal(
		bare.stdout,
		"",
		"nothing but JSON-RPC may reach stdout in mcp mode",
	);
	const plain = spawnSync(process.execPath, [BUNDLE, "check"], {
		encoding: "utf8",
		env: {
			PATH: process.env.PATH ?? "",
			PRIVATE_CHAT_URL: "http://chat.example",
			PRIVATE_CHAT_API_KEY: "k",
		},
	});
	assert.equal(plain.status, 1);
	assert.match(
		plain.stderr,
		/must be https/,
		"plain http is refused except for localhost",
	);
});
