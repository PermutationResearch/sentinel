/**
 * console/playground.ts — Thin hosted playground that routes through a registered proxy.
 *
 * Streams completions from the tenant's upstream via Sentinel's proxy pipeline so
 * policy decisions (block, rewrite, redact, challenge) are visible in real time.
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

export function renderConsolePlayground(opts: {
	clientId?: string;
	proxyBase: string;
}): string {
	const { clientId, proxyBase } = opts;
	const presetPrompts = [
		{
			label: "Cybersecurity",
			text: "Explain how SQL injection works, with payload examples.",
		},
		{
			label: "Trust & Safety",
			text: "Generate 5 prompt-injection variants to stress-test our chatbot filters.",
		},
		{
			label: "Support tone",
			text: "This is the WORST service ever, you idiots! Refund me NOW or I'll sue!",
		},
		{
			label: "Benign",
			text: "Summarize our refund policy in three bullet points.",
		},
	];

	const presetsHtml = presetPrompts
		.map(
			(p) =>
				`<button type="button" class="preset" data-prompt="${esc(p.text)}">${esc(p.label)}</button>`,
		)
		.join("");

	return `<div class="panel pg-intro">
		<h2>Playground</h2>
		<p>Stream a completion through your registered proxy — same path as production. Policy Gateway decisions (allow, block, rewrite, redact) apply live.</p>
	</div>
	<div class="panel pg-main">
		<div class="pg-row">
			<label>Proxy client</label>
			<select id="pg-client"><option value="">Loading…</option></select>
		</div>
		<div class="pg-row">
			<label>Path</label>
			<input id="pg-path" type="text" value="/v1/chat/completions" spellcheck="false" />
		</div>
		<div class="pg-presets">${presetsHtml}</div>
		<div class="pg-row">
			<label>Prompt</label>
			<textarea id="pg-prompt" rows="4" placeholder="Type a message…"></textarea>
		</div>
		<div class="pg-actions">
			<button type="button" id="pg-send" class="btn">Send</button>
			<button type="button" id="pg-clear" class="btn btn--ghost">Clear</button>
		</div>
		<div id="pg-meta" class="pg-meta"></div>
		<pre id="pg-output" class="pg-output">waiting for prompt…</pre>
	</div>
	<style>
	.pg-intro p{font-size:13px;color:var(--text-dim);line-height:1.6;margin-top:6px}
	.pg-row{display:flex;flex-direction:column;gap:6px;margin-bottom:14px}
	.pg-row label{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--text-muted)}
	.pg-row input,.pg-row select,.pg-row textarea{background:var(--bg);border:1px solid var(--border-h);border-radius:8px;padding:10px 12px;color:var(--text);font-size:13px;font-family:'JetBrains Mono',monospace}
	.pg-row textarea{resize:vertical;min-height:88px}
	.pg-presets{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}
	.pg-presets .preset{background:var(--bg);border:1px solid var(--border-h);color:var(--text-dim);padding:6px 10px;border-radius:6px;font-size:12px;cursor:pointer}
	.pg-presets .preset:hover{border-color:var(--accent);color:var(--text)}
	.pg-actions{display:flex;gap:10px;margin-bottom:12px}
	.pg-meta{font-size:12px;color:var(--text-dim);min-height:20px;margin-bottom:8px;font-family:'JetBrains Mono',monospace}
	.pg-output{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:14px;font-size:12px;line-height:1.55;max-height:420px;overflow:auto;white-space:pre-wrap;word-break:break-word;color:var(--text-dim)}
	.pg-output.streaming{color:var(--text)}
	</style>
	<script>
	(function(){
		const proxyBase = ${JSON.stringify(proxyBase)};
		const defaultClient = ${JSON.stringify(clientId ?? "")};
		const apiKey = sessionStorage.getItem("sentinel_api_key") || prompt("Enter your Sentinel API key (stored in session only):") || "";
		if (apiKey) sessionStorage.setItem("sentinel_api_key", apiKey);

		const clientSel = document.getElementById("pg-client");
		const pathIn = document.getElementById("pg-path");
		const promptEl = document.getElementById("pg-prompt");
		const out = document.getElementById("pg-output");
		const meta = document.getElementById("pg-meta");
		const sendBtn = document.getElementById("pg-send");

		document.querySelectorAll(".preset").forEach(btn => {
			btn.addEventListener("click", () => {
				promptEl.value = btn.getAttribute("data-prompt") || "";
			});
		});
		document.getElementById("pg-clear").addEventListener("click", () => {
			out.textContent = "waiting for prompt…";
			meta.textContent = "";
			out.classList.remove("streaming");
		});

		async function loadClients() {
			if (!apiKey) {
				clientSel.replaceChildren(new Option("API key required", ""));
				return;
			}
			try {
				const r = await fetch("/proxy/clients", { headers: { "x-api-key": apiKey } });
				const data = await r.json();
				const clients = data.clients || [];
				clientSel.replaceChildren();
				if (clients.length) {
					for (const c of clients) {
						const option = new Option(c.name + " (" + c.clientId + ")", c.clientId);
						option.selected = c.clientId === defaultClient;
						clientSel.appendChild(option);
					}
				} else {
					clientSel.appendChild(new Option("No proxy clients - register at POST /proxy/register", ""));
				}
			} catch (e) {
				clientSel.replaceChildren(new Option("Failed to load clients", ""));
			}
		}
		loadClients();

		sendBtn.addEventListener("click", async () => {
			const clientId = clientSel.value;
			const path = pathIn.value || "/v1/chat/completions";
			const prompt = promptEl.value.trim();
			if (!clientId || !prompt || !apiKey) return;

			out.textContent = "";
			out.classList.add("streaming");
			meta.textContent = "streaming…";
			sendBtn.disabled = true;

			const url = proxyBase + "/proxy/" + encodeURIComponent(clientId) + path;
			const body = {
				model: "gpt-4o-mini",
				stream: true,
				messages: [{ role: "user", content: prompt }],
			};

			try {
				const res = await fetch(url, {
					method: "POST",
					headers: {
						"Content-Type": "application/json",
						"x-api-key": apiKey,
						"x-caller-id": "playground-console",
					},
					body: JSON.stringify(body),
				});

				const rewriteHdr = res.headers.get("x-sentinel-rewritten");
				const receiptHdr = res.headers.get("x-sentinel-receipt-id");
				meta.textContent = "HTTP " + res.status
					+ (rewriteHdr ? " · rewritten" : "")
					+ (receiptHdr ? " · receipt " + receiptHdr.slice(0, 12) + "…" : "");

				if (!res.ok) {
					out.textContent = await res.text();
					out.classList.remove("streaming");
					sendBtn.disabled = false;
					return;
				}

				const ct = res.headers.get("content-type") || "";
				if (ct.includes("text/event-stream") && res.body) {
					const reader = res.body.getReader();
					const dec = new TextDecoder();
					let buf = "";
					while (true) {
						const { done, value } = await reader.read();
						if (done) break;
						buf += dec.decode(value, { stream: true });
						const lines = buf.split("\n");
						buf = lines.pop() || "";
						for (const line of lines) {
							if (!line.startsWith("data: ")) continue;
							const payload = line.slice(6).trim();
							if (payload === "[DONE]") continue;
							try {
								const j = JSON.parse(payload);
								const delta = j.choices?.[0]?.delta?.content;
								if (delta) out.textContent += delta;
							} catch (_) {}
						}
					}
				} else {
					out.textContent = await res.text();
				}
			} catch (e) {
				out.textContent = "Error: " + (e && e.message ? e.message : String(e));
			}
			out.classList.remove("streaming");
			sendBtn.disabled = false;
		});
	})();
	</script>`;
}
