import { sanitizeLocally } from "./core.js";
import type { WorkerRequest, WorkerResponse } from "./types.js";
import { createVault, type LocalVault } from "./vault.js";

const ctx = globalThis as unknown as DedicatedWorkerGlobalScope;
let vault: LocalVault | null = null;

ctx.addEventListener("message", (event: MessageEvent<WorkerRequest>) => {
	void handleMessage(event.data);
});

async function handleMessage(message: WorkerRequest): Promise<void> {
	try {
		if (message.type === "sanitize") {
			const result = await sanitizeLocally(message.text, {
				mode: message.mode,
				localVault: message.localVault,
				worker: true,
				detectorPreset: message.detectorPreset,
				vault: vaultFor(message.localVault),
			});
			post({ type: "result", id: message.id, result });
			return;
		}

		vault = null;
		post({ type: "reset", id: message.id });
	} catch (error) {
		post({
			type: "error",
			id: message.id,
			error: error instanceof Error ? error.message : "VeilStream worker failed",
		});
	}
}

function post(message: WorkerResponse): void {
	ctx.postMessage(message);
}

function vaultFor(kind: "none" | "memory" | "sessionStorage"): LocalVault {
	if (kind === "none") return createVault("none");
	vault ??= createVault(kind);
	return vault;
}
