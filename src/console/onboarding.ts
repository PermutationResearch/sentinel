/**
 * console/onboarding.ts — First-run proof flow for the AI API trust layer.
 */

function esc(s: string): string {
	return s.replace(
		/[&<>"']/g,
		(c) =>
			({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
				c
			] as string,
	);
}

export function renderConsoleOnboarding(opts: {
	proxyBase: string;
	clientId?: string;
	step?: number;
}): string {
	const { proxyBase, clientId, step = 1 } = opts;
	const steps = [
		"Run probe",
		"Register proxy",
		"Send smoke request",
		"View live decision",
		"Switch to observe",
		"Invite security/compliance",
	];

	const stepBody =
		step === 1
			? renderProbeStep()
			: step === 2
				? renderRegisterStep(proxyBase)
				: step === 3
					? renderTestStep(clientId ?? "")
					: step === 4
						? renderLiveDecisionStep(clientId ?? "")
						: step === 5
							? renderEnforceStep(clientId ?? "", proxyBase)
							: renderInviteStep(clientId ?? "");

	return `<div class="onboarding">
	<div class="onboarding-steps">
		${steps
			.map((label, i) => {
				const n = i + 1;
				const cls =
					step === n
						? " onboarding-step--active"
						: step > n
							? " onboarding-step--done"
							: "";
				return `<div class="onboarding-step${cls}"><span class="n">${n}</span> ${esc(label)}</div>`;
			})
			.join("")}
	</div>
	<div class="panel">
		<div class="eyebrow">The trust layer for AI APIs</div>
		<h2>First-run checklist</h2>
		<p>One guided lane: choose one API, connect the upstream, observe traffic, run the bad-request demo, send SIEM events, review false positives, generate the report, then enforce sensitive routes.</p>
	</div>
	${stepBody}
	<style>
	.onboarding-steps{display:flex;gap:12px;margin-bottom:24px;flex-wrap:wrap}
	.onboarding-step{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--text-muted);padding:8px 12px;border-radius:8px;border:1px solid var(--border)}
	.onboarding-step--active{border-color:var(--accent);color:var(--text);background:var(--accent-dim)}
	.onboarding-step--done{color:var(--green);border-color:rgba(0,210,106,.3)}
	.onboarding-step .n{display:inline-flex;width:22px;height:22px;align-items:center;justify-content:center;border-radius:50%;background:var(--bg);font-size:11px;font-weight:600}
	.onboarding-step--active .n{background:var(--accent);color:#fff}
	.ob-form{display:flex;flex-direction:column;gap:12px;max-width:520px}
	.ob-form label{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--text-muted)}
	.ob-form input,.ob-form select{background:var(--bg);border:1px solid var(--border-h);border-radius:8px;padding:10px 12px;color:var(--text);font-size:13px;font-family:'JetBrains Mono',monospace}
	.ob-msg{font-size:13px;margin-top:12px;padding:10px 12px;border-radius:8px;display:none}
	.ob-msg.ok{display:block;background:var(--green-dim);color:var(--green)}
	.ob-msg.err{display:block;background:rgba(255,15,15,.12);color:var(--accent)}
	</style>
	</div>`;
}

function renderProbeStep(): string {
	return `<div class="panel">
		<h2>Run the free probe first</h2>
		<p style="font-size:13px;color:var(--text-dim);margin:8px 0 16px">Before changing traffic, prove the risk. Run a passive audit or active probe, capture missed attack classes, then continue into the same guided setup lane.</p>
		<a class="btn" href="/console/probe">Run probe →</a>
		<a class="btn btn--ghost" href="/console/onboarding?step=2" style="margin-left:8px">Register proxy →</a>
	</div>`;
}

function renderRegisterStep(proxyBase: string): string {
	return `<div class="panel">
		<h2>Run probe, then register your upstream API</h2>
		<p style="font-size:13px;color:var(--text-dim);margin:8px 0 16px">Connect one production-like API in observe mode. The next screens use this same client for the demo, live decisions, report evidence, and security handoff.</p>
		<form class="ob-form" id="ob-register">
			<label>Client ID (URL slug)</label>
			<input name="clientId" required pattern="[a-z0-9-]+" placeholder="my-llm-prod" />
			<label>Display name</label>
			<input name="name" required placeholder="Production LLM" />
			<label>Upstream base URL</label>
			<input name="targetBaseUrl" required placeholder="https://api.abliteration.ai/v1" />
			<label>Upstream API key</label>
			<input name="authValue" type="password" required placeholder="Bearer sk-… or raw key" />
			<label>Adapter</label>
			<select name="adapter"><option value="openai">OpenAI-compatible</option><option value="anthropic">Anthropic-compatible</option><option value="generic-json">Generic JSON</option></select>
			<button type="submit" class="btn">Register proxy →</button>
		</form>
		<div id="ob-register-msg" class="ob-msg"></div>
	</div>
	<script>
	(function(){
		const apiKey = sessionStorage.getItem("sentinel_api_key") || prompt("Enter your Sentinel API key:") || "";
		if (apiKey) sessionStorage.setItem("sentinel_api_key", apiKey);
		document.getElementById("ob-register").addEventListener("submit", async (e) => {
			e.preventDefault();
			const msg = document.getElementById("ob-register-msg");
			msg.className = "ob-msg";
			const fd = new FormData(e.target);
			let auth = fd.get("authValue");
			if (auth && !String(auth).startsWith("Bearer ")) auth = "Bearer " + auth;
			const body = {
				clientId: fd.get("clientId"),
				name: fd.get("name"),
				targetBaseUrl: fd.get("targetBaseUrl"),
				authHeader: "Authorization",
				authValue: auth,
				adapter: fd.get("adapter"),
				policy: { mode: "observe", observeOnly: true }
			};
			try {
				const r = await fetch("${esc(proxyBase)}/proxy/register", {
					method: "POST",
					headers: { "Content-Type": "application/json", "x-api-key": apiKey },
					body: JSON.stringify(body)
				});
				const data = await r.json();
				if (!r.ok) throw new Error(data.error || data.message || r.status);
				msg.textContent = "Registered in observe mode. Redirecting to smoke test…";
				msg.className = "ob-msg ok";
				setTimeout(() => {
					window.location.href = "/console/onboarding?step=3&clientId=" + encodeURIComponent(body.clientId);
				}, 800);
			} catch (err) {
				msg.textContent = err.message || String(err);
				msg.className = "ob-msg err";
			}
		});
	})();
	</script>`;
}

function renderTestStep(clientId: string): string {
	const q = clientId
		? `<p style="font-size:13px;color:var(--text-dim);margin-bottom:16px">Send one benign request and one controlled bad prompt through <span class="mono">${esc(clientId)}</span>. The console will turn the result into the same proof chain security teams need: decision, receipt, cost saved, identity confidence, and network context.</p>
		<a class="btn" href="/console/playground?clientId=${encodeURIComponent(clientId)}">Open playground →</a>
		<a class="btn btn--ghost" href="/console/onboarding?step=4&clientId=${encodeURIComponent(clientId)}" style="margin-left:8px">View live decision →</a>`
		: `<p class="ob-msg err" style="display:block">Missing clientId — <a href="/console/onboarding?step=1">register first</a></p>`;
	return `<div class="panel"><h2>Send smoke request</h2>${q}</div>`;
}

function renderEnforceStep(clientId: string, proxyBase: string): string {
	if (!clientId) {
		return `<div class="panel"><p>Missing clientId. <a href="/console/onboarding?step=1">Start over</a></p></div>`;
	}
	return `<div class="panel">
		<h2>Switch from observe to enforce</h2>
		<p style="font-size:13px;color:var(--text-dim);margin:8px 0 16px">Keep observe mode until the blocked-risk report shows acceptable false positives and p95 latency. Then enforce route by route instead of flipping the whole API at once.</p>
		<button type="button" class="btn" id="ob-enforce">Enable block mode</button>
		<div id="ob-enforce-msg" class="ob-msg"></div>
		<p style="margin-top:16px;font-size:12px;color:var(--text-muted)">Proxy URL: <span class="mono">${esc(proxyBase)}/proxy/${esc(clientId)}/v1/chat/completions</span></p>
		<a class="btn btn--ghost" href="/console/onboarding?step=6&clientId=${encodeURIComponent(clientId)}">Invite security/compliance →</a>
	</div>
	<script>
	(function(){
		const apiKey = sessionStorage.getItem("sentinel_api_key") || "";
		document.getElementById("ob-enforce").addEventListener("click", async () => {
			const msg = document.getElementById("ob-enforce-msg");
			msg.className = "ob-msg";
			try {
				const r = await fetch("${esc(proxyBase)}/admin/proxy/${esc(clientId)}/policy", {
					method: "POST",
					headers: { "Content-Type": "application/json", "x-api-key": apiKey },
					body: JSON.stringify({
						policy: { mode: "block", observeOnly: false, blockOnInjection: true },
						reason: "onboarding-enforcement"
					})
				});
				const data = await r.json();
				if (!r.ok) throw new Error(data.error || data.message || r.status);
				msg.textContent = "Enforcement enabled. Your proxy is production-ready.";
				msg.className = "ob-msg ok";
			} catch (err) {
				msg.textContent = err.message || String(err);
				msg.className = "ob-msg err";
			}
		});
	})();
	</script>`;
}

function renderLiveDecisionStep(clientId: string): string {
	if (!clientId) {
		return `<div class="panel"><p>Missing clientId. <a href="/console/onboarding?step=2">Register first</a></p></div>`;
	}
	return `<div class="panel">
		<h2>View the live decision</h2>
		<p style="font-size:13px;color:var(--text-dim);margin:8px 0 16px">Open live traffic and confirm the proof chain in one place: decision, reason codes, receipt ID, identity confidence, added latency, and whether network intelligence helped.</p>
		<a class="btn" href="/network/overview?clientId=${encodeURIComponent(clientId)}&view=traffic">Open live traffic →</a>
		<a class="btn btn--ghost" href="/console/onboarding?step=5&clientId=${encodeURIComponent(clientId)}" style="margin-left:8px">Review observe mode →</a>
	</div>`;
}

function renderInviteStep(clientId: string): string {
	const trustHref = clientId
		? `/trust/${encodeURIComponent(clientId)}`
		: "/console/compliance";
	return `<div class="panel">
		<h2>Invite security and compliance</h2>
		<p style="font-size:13px;color:var(--text-dim);margin:8px 0 16px">Share one clean handoff: trust center, blocked-risk report, Splunk dashboard, receipts, false-positive notes, and recommended route policy.</p>
		<a class="btn" href="${trustHref}">Open trust center →</a>
		<a class="btn btn--ghost" href="/console/demo" style="margin-left:8px">Replay killer demo →</a>
	</div>`;
}
