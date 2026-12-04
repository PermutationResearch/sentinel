import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { chatAppHtml, chatAppScript } from "../src/chat-app/page.js";

test("the page text is built from the operator's settings and escaped", () => {
	const html = chatAppHtml({
		name: '<b>"Acme" & Co</b>',
		prompts: 10,
		windowMs: 86_400_000,
	});
	assert.match(html, /10 free prompts every 24 hours\. No card\./);
	assert.match(html, /&lt;b&gt;&quot;Acme&quot; &amp; Co&lt;\/b&gt;/);
	assert.doesNotMatch(html, /<b>/, "the name cannot inject markup");
	const offer = (prompts: number, windowMs: number) =>
		chatAppHtml({ name: "Chat", prompts, windowMs });
	assert.match(offer(5, 3_600_000), /5 free prompts every hour\./);
	assert.match(offer(5, 5_400_000), /5 free prompts every 90 minutes\./);
	assert.doesNotMatch(
		html,
		/Plans from/,
		"no price unless the server names one",
	);
	assert.match(
		chatAppHtml({
			name: "Chat",
			prompts: 10,
			windowMs: 86_400_000,
			plansFrom: 10,
		}),
		/No card\. Plans from \$10 a month\./,
	);
});

test("the page carries no inline code and loads nothing from elsewhere", () => {
	const html = chatAppHtml({ name: "Chat", prompts: 10, windowMs: 86_400_000 });
	const scripts = [...html.matchAll(/<script\b[^>]*>/g)].map((tag) => tag[0]);
	assert.deepEqual(scripts, ['<script src="/chat/app.js" defer>']);
	assert.doesNotMatch(html, /<style\b|\sstyle=|\son[a-z]+=/i);
	assert.doesNotMatch(html, /https?:\/\//, "no outside addresses in the page");

	// The script is the bundled React app: it must stand alone and be valid script.
	const script = chatAppScript();
	assert.doesNotMatch(script, /^\s*import\s/m);
	assert.doesNotThrow(() => new Function(script));
});

test("the app's own code never turns text into HTML or calls another address", () => {
	// React's internals mention both (error links, its HTML path), so the rule
	// applies to the code written for this page, comments aside.
	const files = readdirSync("src/chat-app/ui", {
		recursive: true,
		encoding: "utf8",
	}).filter((file) => /\.tsx?$/.test(file));
	assert.ok(
		files.length > 10,
		`the app's source is found (${files.length} files)`,
	);
	for (const file of files) {
		const code = readFileSync(join("src/chat-app/ui", file), "utf8")
			.replace(/\/\*[\s\S]*?\*\//g, "")
			.replace(/^\s*\/\/.*$/gm, "");
		assert.doesNotMatch(
			code,
			/innerHTML|outerHTML|insertAdjacentHTML|dangerouslySetInnerHTML|\beval\(|new Function/,
			`${file} sets no HTML from text`,
		);
		assert.doesNotMatch(code, /https?:\/\//, `${file} calls this origin only`);
	}
});

test("the committed app bundle matches its source", {
	timeout: 120_000,
}, async () => {
	const { buildChatUiModule } = await import("../scripts/build-chat-ui.js");
	assert.equal(
		await buildChatUiModule(),
		readFileSync("src/chat-app/ui-bundle.generated.ts", "utf8"),
		"run: npx tsx scripts/build-chat-ui.ts",
	);
});

test("the application serves the page and signs the browser in with a cookie", async () => {
	const dir = mkdtempSync(join(tmpdir(), "chat-app-"));
	const environment: Record<string, string> = {
		DATA_DIR: dir,
		DEV_MODE: "true",
		REPUTATION_BACKEND: "offchain",
		PRIVY_ENABLED: "false",
		REPORTS_ENABLED: "false",
		ADMIN_API_KEY: "test-admin",
		PORT: "8000",
		BASE_URL: "http://localhost:8000",
		USER_DB_FILE: join(dir, "users.json"),
		PROXY_DB_FILE: join(dir, "proxy-clients.json"),
		PROXY_TOKEN_DB_FILE: join(dir, "proxy-tokens.json"),
		REPORTING_DB_FILE: join(dir, "reporting.json"),
		REPUTATION_DB_FILE: join(dir, "reputation.json"),
		IDENTITY_RECORDS_FILE: join(dir, "identity-records.json"),
		FEEDBACK_RECORDS_FILE: join(dir, "feedback-records.json"),
		VALIDATION_RECORDS_FILE: join(dir, "validation-records.json"),
		TRUST_RECEIPTS_FILE: join(dir, "trust-receipts.json"),
		COMPLIANCE_AUDIT_FILE: join(dir, "compliance-audit.json"),
		CUSTODY_AUTHORITY_FILE: join(dir, "custody-authorities.json"),
		CUSTODY_GOVERNANCE_FILE: join(dir, "custody-governance.json"),
		CHAT_APP_NAME: "Quiet Chat",
		// Set explicitly so a developer's .env cannot switch the provider.
		FREE_CHAT_PROVIDER: "",
		FREE_CHAT_UPSTREAM_BASE_URL: "https://provider.test/v1",
		FREE_CHAT_UPSTREAM_API_KEY: "provider-test-key",
		FREE_CHAT_MODEL: "vendor/free-model",
		FREE_CHAT_PROMPTS: "3",
	};
	Object.assign(process.env, environment);
	const realFetch = globalThis.fetch;
	globalThis.fetch = async (input, init) =>
		String(input).startsWith("https://provider.test/")
			? Response.json({
					choices: [{ message: { role: "assistant", content: "Hello." } }],
				})
			: realFetch(input, init);
	try {
		const { app } = (await import(
			`../src/index.ts?t=${Date.now()}`
		)) as typeof import("../src/index.js");
		const call = (
			path: string,
			options: { body?: unknown; cookie?: string; apiKey?: string } = {},
		) =>
			app.request(`http://localhost:8000${path}`, {
				method: options.body === undefined ? "GET" : "POST",
				headers: {
					"Content-Type": "application/json",
					...(options.cookie ? { cookie: options.cookie } : {}),
					...(options.apiKey ? { "x-api-key": options.apiKey } : {}),
				},
				body:
					options.body === undefined ? undefined : JSON.stringify(options.body),
			});
		const prompt = { messages: [{ role: "user", content: "Hi" }] };

		const page = await call("/chat");
		assert.equal(page.status, 200);
		assert.match(page.headers.get("content-type") ?? "", /^text\/html/);
		const policy = page.headers.get("content-security-policy") ?? "";
		assert.match(policy, /default-src 'none'/);
		assert.match(policy, /script-src 'self';/);
		assert.match(policy, /connect-src 'self';/);
		assert.doesNotMatch(policy, /unsafe-inline|unsafe-eval|https?:/);
		assert.match(await page.text(), /<title>Quiet Chat<\/title>/);
		const script = await call("/chat/app.js");
		assert.match(script.headers.get("content-type") ?? "", /^text\/javascript/);
		const styles = await call("/chat/app.css");
		assert.match(styles.headers.get("content-type") ?? "", /^text\/css/);

		assert.deepEqual(await (await call("/chat/session")).json(), {
			signedIn: false,
		});
		assert.equal(
			(await call("/chat/passkeys")).status,
			401,
			"listing passkeys needs a signed-in browser",
		);
		assert.equal(
			(await call("/chat/passkeys/options", { body: {} })).status,
			401,
			"adding a passkey needs a signed-in browser",
		);
		assert.equal(
			(await call("/chat/v1/chat/completions", { body: prompt })).status,
			401,
			"no key and no cookie",
		);
		assert.equal(
			(await call("/chat/session", { body: { apiKey: "rep_not_a_key" } }))
				.status,
			401,
		);

		const registered = await call("/auth/register", {
			body: { email: "page-user@test.local" },
		});
		const apiKey = (await registered.json()).apiKey as string;
		const signedIn = await call("/chat/session", { body: { apiKey } });
		assert.equal(signedIn.status, 200);
		assert.deepEqual(await signedIn.json(), {
			signedIn: true,
			email: "page-user@test.local",
		});
		const setCookie = signedIn.headers.get("set-cookie") ?? "";
		assert.match(setCookie, /HttpOnly/i, "the page's script cannot read it");
		assert.match(setCookie, /SameSite=Strict/i, "other sites cannot send it");
		assert.match(setCookie, /Path=\//);
		const cookie = setCookie.split(";")[0];

		assert.deepEqual(await (await call("/chat/session", { cookie })).json(), {
			signedIn: true,
			email: "page-user@test.local",
		});
		const answered = await call("/chat/v1/chat/completions", {
			body: prompt,
			cookie,
		});
		assert.equal(answered.status, 200, "the cookie alone is enough to chat");
		assert.equal(answered.headers.get("X-Free-Prompts-Remaining"), "2");
		// The same account by key shares the same allowance.
		const byKey = await call("/chat/v1/chat/completions", {
			body: prompt,
			apiKey,
		});
		assert.equal(byKey.headers.get("X-Free-Prompts-Remaining"), "1");
		assert.equal(
			(
				await call("/chat/v1/chat/completions", {
					body: prompt,
					cookie: `${cookie.split("=")[0]}=forged`,
				})
			).status,
			401,
			"a made-up cookie is not a session",
		);

		const signedOut = await call("/chat/session/logout", { body: {}, cookie });
		assert.deepEqual(await signedOut.json(), { signedIn: false });
		assert.match(
			signedOut.headers.get("set-cookie") ?? "",
			/Max-Age=0/i,
			"the browser is told to drop the cookie",
		);
	} finally {
		globalThis.fetch = realFetch;
		for (const name of Object.keys(environment)) delete process.env[name];
		rmSync(dir, { recursive: true, force: true });
	}
});
