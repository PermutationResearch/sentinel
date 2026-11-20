import type { TenantMetrics } from "../observability.js";
import type { ProxyClient } from "../proxy-store.js";

type PublicProxyClient = Omit<ProxyClient, "authValue">;

function esc(value: unknown): string {
	return String(value ?? "").replace(
		/[&<>"']/g,
		(character) =>
			({
				"&": "&amp;",
				"<": "&lt;",
				">": "&gt;",
				'"': "&quot;",
				"'": "&#39;",
			})[character] as string,
	);
}

export function renderProxyWorkspace(input: {
	clients: Array<{
		client: PublicProxyClient;
		metrics: (TenantMetrics & { avgLatencyMs: number }) | null;
	}>;
	baseUrl: string;
	organizationId?: string;
	notice?: string;
	error?: string;
}): string {
	const { clients, baseUrl, organizationId, notice, error } = input;
	const totalRequests = clients.reduce(
		(sum, item) => sum + (item.metrics?.requests ?? 0),
		0,
	);
	const totalBlocked = clients.reduce(
		(sum, item) =>
			sum +
			(item.metrics?.blockedInjection ?? 0) +
			(item.metrics?.blockedReputation ?? 0),
		0,
	);
	const orgField = organizationId
		? `<input type="hidden" name="organizationId" value="${esc(organizationId)}">`
		: "";
	const clientRows = clients.length
		? clients
				.map(({ client, metrics }) => {
					const policyMode = client.policy?.mode ?? "default";
					const protectedUrl = `${baseUrl}/proxy/${client.clientId}`;
					return `<article class="proxy-card"><header><div><span class="proxy-status ${client.blockOnFlag ? "is-protected" : "is-observe"}">${client.blockOnFlag ? "enforcing" : "observe"}</span><h3>${esc(client.name)}</h3><code>${esc(client.clientId)}</code></div><div class="proxy-requests"><strong>${metrics?.requests ?? 0}</strong><span>requests</span></div></header><div class="proxy-route"><span>Protected endpoint</span><code>${esc(protectedUrl)}</code></div><div class="proxy-route"><span>Upstream</span><code>${esc(client.targetBaseUrl)}</code></div><dl><div><dt>Adapter</dt><dd>${esc(client.adapter ?? "generic-json")}</dd></div><div><dt>Policy</dt><dd>${esc(policyMode)}</dd></div><div><dt>Secure mode</dt><dd>${client.secureMode?.enabled ? "enabled" : "off"}</dd></div><div><dt>Blocked</dt><dd>${(metrics?.blockedInjection ?? 0) + (metrics?.blockedReputation ?? 0)}</dd></div><div><dt>Trust p95</dt><dd>${metrics?.p95TrustDecisionLatencyMs ?? 0} ms</dd></div><div><dt>Routes</dt><dd>${client.routePolicies?.length ?? 0}</dd></div></dl></article>`;
				})
				.join("")
		: `<div class="proxy-empty"><div class="proxy-empty__mark">↗</div><h2>No proxy endpoints connected</h2><p>Register an upstream below. Its secret is encrypted at rest and never returned after registration.</p></div>`;
	const alert = error
		? `<div class="proxy-alert proxy-alert--error"><strong>Endpoint not created</strong><span>${esc(error)}</span></div>`
		: notice
			? `<div class="proxy-alert proxy-alert--notice"><strong>Endpoint registered</strong><span>${esc(notice)}</span></div>`
			: "";

	return `<style>
.proxy-workspace{--px-ink:#eceae4;--px-secondary:#aaa79f;--px-tertiary:#77746d;--px-muted:#55534d;--px-surface:#101214;--px-raised:#15181a;--px-control:#090a0b;--px-line:rgba(236,234,228,.09);--px-green:#70b889;--px-amber:#d6a65d;--px-red:#d46b65;color:var(--px-ink)}.proxy-head{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:24px;align-items:end;margin-bottom:16px}.proxy-kicker{color:#c9a86a;font:600 10px 'JetBrains Mono',monospace;letter-spacing:.12em;text-transform:uppercase}.proxy-head h2{margin:6px 0 5px;font-size:25px;letter-spacing:-.035em}.proxy-head p{max-width:680px;color:var(--px-tertiary);font-size:12px;line-height:1.6}.proxy-summary{display:flex;gap:24px}.proxy-summary div{display:grid;gap:4px;text-align:right}.proxy-summary strong{font:600 20px 'JetBrains Mono',monospace;font-variant-numeric:tabular-nums}.proxy-summary span{color:var(--px-muted);font-size:9px;text-transform:uppercase;letter-spacing:.07em}.proxy-alert{display:grid;grid-template-columns:auto 1fr;gap:12px;margin-bottom:14px;padding:11px 14px;border-radius:9px;font-size:11px}.proxy-alert span{color:var(--px-secondary)}.proxy-alert--notice{background:rgba(112,184,137,.09);color:var(--px-green);box-shadow:inset 0 0 0 1px rgba(112,184,137,.2)}.proxy-alert--error{background:rgba(212,107,101,.09);color:var(--px-red);box-shadow:inset 0 0 0 1px rgba(212,107,101,.2)}
.proxy-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-bottom:16px}.proxy-card{padding:16px;border-radius:10px;background:var(--px-surface);box-shadow:0 0 0 1px var(--px-line);transition-property:background-color,box-shadow;transition-duration:150ms;transition-timing-function:ease-out}.proxy-card:hover{background:var(--px-raised);box-shadow:0 0 0 1px rgba(201,168,106,.22)}.proxy-card header{display:flex;justify-content:space-between;gap:18px;margin-bottom:15px}.proxy-card h3{margin:8px 0 4px;font-size:14px}.proxy-card header code{color:var(--px-muted);font:9px 'JetBrains Mono',monospace}.proxy-status{display:inline-flex;border-radius:999px;padding:4px 7px;font:600 9px 'JetBrains Mono',monospace;text-transform:uppercase}.proxy-status.is-protected{color:var(--px-green);background:rgba(112,184,137,.09)}.proxy-status.is-observe{color:var(--px-amber);background:rgba(214,166,93,.09)}.proxy-requests{text-align:right}.proxy-requests strong,.proxy-requests span{display:block}.proxy-requests strong{font:600 20px 'JetBrains Mono',monospace;font-variant-numeric:tabular-nums}.proxy-requests span{margin-top:4px;color:var(--px-muted);font-size:9px}.proxy-route{display:grid;grid-template-columns:112px minmax(0,1fr);gap:10px;padding:9px 0;border-top:1px solid rgba(236,234,228,.055)}.proxy-route span{color:var(--px-muted);font-size:9px;text-transform:uppercase;letter-spacing:.06em}.proxy-route code{overflow:hidden;color:var(--px-secondary);font:9px 'JetBrains Mono',monospace;text-overflow:ellipsis;white-space:nowrap}.proxy-card dl{display:grid;grid-template-columns:repeat(3,1fr);gap:1px;margin-top:9px;background:var(--px-line)}.proxy-card dl div{padding:10px;background:#0d0f10}.proxy-card dt{color:var(--px-muted);font-size:8px;text-transform:uppercase}.proxy-card dd{margin:5px 0 0;color:var(--px-secondary);font:10px 'JetBrains Mono',monospace;font-variant-numeric:tabular-nums}.proxy-empty{grid-column:1/3;display:grid;place-items:center;min-height:250px;padding:38px;text-align:center;border-radius:10px;background:var(--px-surface);box-shadow:0 0 0 1px var(--px-line)}.proxy-empty__mark{display:grid;place-items:center;width:42px;height:42px;margin-bottom:13px;border-radius:12px;background:rgba(201,168,106,.09);color:#c9a86a}.proxy-empty h2{font-size:15px}.proxy-empty p{max-width:470px;margin-top:7px;color:var(--px-tertiary);font-size:11px;line-height:1.6}
.proxy-create{border-radius:10px;background:var(--px-surface);box-shadow:0 0 0 1px var(--px-line);overflow:hidden}.proxy-create summary{display:flex;align-items:center;justify-content:space-between;min-height:60px;padding:13px 16px;list-style:none;cursor:pointer;transition-property:background-color;transition-duration:150ms;transition-timing-function:ease-out}.proxy-create summary::-webkit-details-marker{display:none}.proxy-create summary:hover,.proxy-create[open] summary{background:var(--px-raised)}.proxy-create summary strong,.proxy-create summary span{display:block}.proxy-create summary strong{font-size:12px}.proxy-create summary span{margin-top:4px;color:var(--px-tertiary);font-size:10px}.proxy-create summary b{color:#c9a86a;font-size:11px}.proxy-form{display:grid;gap:12px;padding:16px;background:#0d0f10}.proxy-form-row{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.proxy-form label{display:grid;gap:6px}.proxy-form label>span{color:var(--px-secondary);font-size:10px;font-weight:600}.proxy-form label>small{color:var(--px-muted);font-size:9px;line-height:1.45}.proxy-form input,.proxy-form select{width:100%;min-height:42px;padding:9px 10px;border:1px solid rgba(236,234,228,.1);border-radius:7px;outline:0;background:var(--px-control);color:var(--px-ink);transition-property:border-color,box-shadow;transition-duration:150ms;transition-timing-function:ease-out}.proxy-form input:focus,.proxy-form select:focus{border-color:rgba(201,168,106,.38);box-shadow:0 0 0 3px rgba(201,168,106,.1)}.proxy-form-check{display:flex!important;grid-column:1/3;grid-template-columns:20px 1fr!important;align-items:center;min-height:40px}.proxy-form-check input{width:18px;height:18px;min-height:0}.proxy-form button{min-height:42px;border:0;border-radius:7px;background:#c9a86a;color:#17140e;font-weight:700;cursor:pointer;transition-property:background-color,box-shadow,scale;transition-duration:150ms;transition-timing-function:ease-out}.proxy-form button:hover{background:#d8b878;box-shadow:0 6px 18px rgba(201,168,106,.12)}.proxy-form button:active{scale:.96}
.proxy-workspace{--px-ink:#172033;--px-secondary:#536071;--px-tertiary:#74808e;--px-muted:#98a1ac;--px-surface:#fff;--px-raised:#f3f6f8;--px-control:#eef1f4;--px-line:rgba(23,32,51,.10);--px-green:#357154;--px-amber:#8b651f;--px-red:#a44945;font-family:var(--font)}.proxy-kicker,.proxy-create summary b{color:var(--accent)}.proxy-card{border-radius:14px;box-shadow:0 0 0 1px var(--px-line),0 9px 26px rgba(35,52,72,.035)}.proxy-card:hover{box-shadow:0 0 0 1px rgba(49,95,134,.22),0 12px 30px rgba(35,52,72,.055)}.proxy-route{border-top-color:rgba(23,32,51,.06)}.proxy-card dl div,.proxy-form{background:#f7f9fb}.proxy-empty__mark{background:#e7eef4;color:var(--accent)}.proxy-form input,.proxy-form select{border-color:rgba(23,32,51,.14)}.proxy-form input:focus,.proxy-form select:focus{border-color:rgba(49,95,134,.48);background:#fff;box-shadow:0 0 0 3px rgba(49,95,134,.10)}.proxy-form button{background:var(--accent);color:#fff}.proxy-form button:hover{background:var(--accent-hover);box-shadow:0 6px 18px rgba(49,95,134,.14)}
@media(max-width:900px){.proxy-head{grid-template-columns:1fr}.proxy-summary{justify-content:flex-start}.proxy-summary div{text-align:left}.proxy-grid{grid-template-columns:1fr}.proxy-empty{grid-column:1}.proxy-card dl{grid-template-columns:repeat(2,1fr)}}@media(max-width:600px){.proxy-form-row{grid-template-columns:1fr}.proxy-form-check{grid-column:1!important}.proxy-card dl{grid-template-columns:1fr}.proxy-route{grid-template-columns:1fr}.proxy-summary{display:grid;grid-template-columns:1fr 1fr}}@media(prefers-reduced-motion:reduce){.proxy-workspace *{transition-duration:0ms!important}}
</style><section class="proxy-workspace"><header class="proxy-head"><div><div class="proxy-kicker">Protected gateway inventory</div><h2>Proxy endpoints</h2><p>Route an API through Reputation API to enforce prompt-injection, reputation, route, output, and secure-mode policy before upstream execution.</p></div><div class="proxy-summary"><div><strong>${clients.length}</strong><span>endpoints</span></div><div><strong>${totalRequests}</strong><span>requests</span></div><div><strong>${totalBlocked}</strong><span>blocked</span></div></div></header>${alert}<section class="proxy-grid">${clientRows}</section><details class="proxy-create"${clients.length === 0 ? " open" : ""}><summary><div><strong>Register a protected endpoint</strong><span>The upstream credential is encrypted and never displayed again.</span></div><b>Configure →</b></summary><form class="proxy-form" method="post" action="/console/proxy">${orgField}<div class="proxy-form-row"><label><span>Endpoint ID</span><input name="clientId" required pattern="[a-z0-9-]{3,64}" placeholder="northstar-production"><small>Lowercase letters, numbers, and hyphens.</small></label><label><span>Display name</span><input name="name" required placeholder="Northstar Production API"></label></div><label><span>Upstream base URL</span><input name="targetBaseUrl" type="url" required placeholder="https://api.example.com"></label><div class="proxy-form-row"><label><span>Authentication header</span><input name="authHeader" value="Authorization" required></label><label><span>Upstream secret</span><input name="authValue" type="password" required autocomplete="new-password" placeholder="Bearer sk_..."></label></div><div class="proxy-form-row"><label><span>Adapter</span><select name="adapter"><option value="generic-json">Generic JSON</option><option value="openai">OpenAI-compatible</option><option value="anthropic">Anthropic</option></select></label><label><span>Prompt fields</span><input name="promptFields" value="prompt,messages,input" placeholder="prompt,messages,input"></label><label class="proxy-form-check"><input name="blockOnFlag" type="checkbox" checked><span>Block flagged reputation and injection events</span></label></div><button type="submit">Register protected endpoint</button></form></details></section>`;
}
