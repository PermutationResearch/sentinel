export type ProxyTimingStage =
	| "routePolicyMs"
	| "requestPrepMs"
	| "inspectionMs"
	| "reputationMs"
	| "policyDecisionMs"
	| "relayCacheMs"
	| "upstreamMs"
	| "responseMs";

export type ProxyLatencyBreakdown = Partial<Record<ProxyTimingStage, number>>;

export type ProxyTiming = {
	mark(stage: ProxyTimingStage): void;
	snapshot(): ProxyLatencyBreakdown;
	headerValue(): string;
};

export function createProxyTiming(startMs = Date.now()): ProxyTiming {
	let lastMs = startMs;
	const stages: ProxyLatencyBreakdown = {};

	function mark(stage: ProxyTimingStage): void {
		const now = Date.now();
		stages[stage] = Math.max(0, now - lastMs);
		lastMs = now;
	}

	function snapshot(): ProxyLatencyBreakdown {
		return { ...stages };
	}

	function headerValue(): string {
		return Object.entries(stages)
			.map(([stage, ms]) => `${stage}:${ms}`)
			.join(",");
	}

	return { mark, snapshot, headerValue };
}
