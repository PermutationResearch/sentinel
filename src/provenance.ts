import { createHash } from "node:crypto";

export type InfluenceProvenance = {
	version: "prov-v1";
	route: string;
	method: string;
	inputChannels: string[];
	untrustedInputRefs: string[];
	trustedPolicyRefs: string[];
	actionBoundary?: {
		class: string;
		privileged: boolean;
		reason: string;
		requireSecureModeOnPromptInfluence: boolean;
	};
	enforcementMode: "block" | "observe" | "surcharge";
	shadowMode: boolean;
	secureModeRequired: boolean;
	outputScan: "default" | "strict" | "off";
};

function ref(label: string, value: string): string {
	const digest = createHash("sha256").update(value).digest("hex").slice(0, 16);
	return `${label}:sha256:${digest}`;
}

export function buildInfluenceProvenance(input: {
	route: string;
	method: string;
	policyVersion: string;
	policyMode: "block" | "observe" | "surcharge";
	shadowMode: boolean;
	secureModeRequired: boolean;
	outputScan: "default" | "strict" | "off";
	agentId: number;
	agentIdSource: string;
	inspectionPrompt?: string | null;
	callerApiKey?: string | null;
	trafficLabel?: string | null;
	routePolicyId?: string | null;
	actionBoundary?: InfluenceProvenance["actionBoundary"];
}): InfluenceProvenance {
	const inputChannels = new Set<string>(["path", "headers"]);
	const untrustedInputRefs = [
		ref("route", `${input.method} ${input.route}`),
		ref("actor", `${input.agentIdSource}:${input.agentId}`),
	];
	if (input.inspectionPrompt) {
		inputChannels.add("body");
		untrustedInputRefs.push(ref("inspection-text", input.inspectionPrompt));
	}
	if (input.callerApiKey) {
		inputChannels.add("auth");
		untrustedInputRefs.push(ref("caller-key", input.callerApiKey));
	}
	if (input.trafficLabel) {
		inputChannels.add("traffic-label");
		untrustedInputRefs.push(ref("traffic-label", input.trafficLabel));
	}

	return {
		version: "prov-v1",
		route: input.route,
		method: input.method,
		inputChannels: [...inputChannels].sort(),
		untrustedInputRefs,
		trustedPolicyRefs: [
			`policy:${input.policyVersion}`,
			...(input.routePolicyId ? [`route-policy:${input.routePolicyId}`] : []),
			...(input.actionBoundary?.privileged
				? [`action-boundary:${input.actionBoundary.class}`]
				: []),
		],
		actionBoundary: input.actionBoundary,
		enforcementMode: input.policyMode,
		shadowMode: input.shadowMode,
		secureModeRequired: input.secureModeRequired,
		outputScan: input.outputScan,
	};
}
