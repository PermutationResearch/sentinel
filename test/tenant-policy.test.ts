import assert from "node:assert/strict";
import test from "node:test";

import type { ProxyClient } from "../src/proxy-store.js";
import {
	classifyActionBoundary,
	resolveRoutePolicy,
} from "../src/tenant-policy.js";

function clientWithRoutePolicies(
	routePolicies: ProxyClient["routePolicies"],
): ProxyClient {
	return {
		clientId: "tenant-route-policy-test",
		name: "Tenant Route Policy Test",
		targetBaseUrl: "https://upstream.example",
		authHeader: "authorization",
		authValue: "test",
		blockOnFlag: true,
		policy: {
			mode: "block",
			observeOnly: false,
			reputationBlockThreshold: 30,
		},
		routePolicies,
		contacts: [],
		registeredAt: Date.now(),
		registeredBy: "test-owner",
	};
}

test("route policy resolution prefers the most specific matching rule", () => {
	const client = clientWithRoutePolicies([
		{
			path: "/admin/*",
			policy: { mode: "observe", observeOnly: true },
		},
		{
			path: "/admin/export",
			policy: {
				mode: "block",
				observeOnly: false,
				reputationBlockThreshold: 5,
			},
		},
	]);

	const resolved = resolveRoutePolicy(client, "/admin/export");

	assert.equal(resolved.rule?.path, "/admin/export");
	assert.equal(resolved.policy.mode, "block");
	assert.equal(resolved.policy.reputationBlockThreshold, 5);
});

test("shadow route policy does not mutate the base tenant policy", () => {
	const client = clientWithRoutePolicies([
		{
			path: "/chat",
			shadowMode: true,
		},
	]);

	const shadowResolved = resolveRoutePolicy(client, "/chat");
	const baseResolved = resolveRoutePolicy(client, "/other");

	assert.equal(shadowResolved.policy.mode, "observe");
	assert.equal(shadowResolved.policy.observeOnly, true);
	assert.equal(baseResolved.policy.mode, "block");
	assert.equal(baseResolved.policy.observeOnly, false);
});

test("action boundary classifies privileged tool and export routes", () => {
	const tool = classifyActionBoundary("/tools/run");
	assert.equal(tool.class, "tool");
	assert.equal(tool.privileged, true);
	assert.equal(tool.requireSecureModeOnPromptInfluence, true);
	assert.equal(tool.forceOutputScan, "strict");

	const exported = classifyActionBoundary("/export/customer-data");
	assert.equal(exported.class, "export");
	assert.equal(exported.privileged, true);
	assert.equal(exported.forceOutputScan, "strict");

	const chat = classifyActionBoundary("/chat/completions");
	assert.equal(chat.class, "standard");
	assert.equal(chat.privileged, false);
	assert.equal(chat.requireSecureModeOnPromptInfluence, false);
});

test("resolved route policy applies action boundary defaults without overriding explicit scan mode", () => {
	const client = clientWithRoutePolicies([
		{
			path: "/tools/debug",
			outputScan: "off",
		},
	]);

	const defaultTool = resolveRoutePolicy(client, "/tools/run");
	assert.equal(defaultTool.actionBoundary.class, "tool");
	assert.equal(defaultTool.outputScan, "strict");
	assert.equal(
		defaultTool.actionBoundary.requireSecureModeOnPromptInfluence,
		true,
	);
	assert.match(defaultTool.policyVersion, /boundary:tool/);

	const explicitTool = resolveRoutePolicy(client, "/tools/debug");
	assert.equal(explicitTool.outputScan, "off");
	assert.equal(explicitTool.actionBoundary.class, "tool");
});
