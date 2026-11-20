import assert from "node:assert/strict";
import test from "node:test";
import { assessIdentityConfidence } from "../src/identity-confidence.js";

test("provider-verified portable identity is explicit high-confidence evidence", () => {
	const assessment = assessIdentityConfidence({
		idSource: "portable",
		hasApiKey: true,
		hasProxyToken: false,
		secureModeVerified: false,
		hasDeclaredAgentId: true,
		trustedDeclaredAgentId: true,
		hasSignedIdentityHint: true,
		verifiedIdentityRef: "binding-verified-one",
		portableProviderTrustTier: "accredited",
	});
	assert.equal(assessment.level, "high");
	assert.ok(
		assessment.evidence.includes("provider-verified portable agent identity"),
	);
	assert.equal(
		assessment.negativeSignals.includes(
			"ignored untrusted declared agent identity",
		),
		false,
	);
});

test("portable identity stable actor reference is bound to the verified binding", () => {
	const base = {
		idSource: "portable" as const,
		hasApiKey: false,
		hasProxyToken: true,
		proxyTokenScopes: ["chat:write"],
		secureModeVerified: false,
		hasDeclaredAgentId: true,
		trustedDeclaredAgentId: true,
		hasSignedIdentityHint: true,
	};
	const first = assessIdentityConfidence({
		...base,
		verifiedIdentityRef: "binding-one",
	});
	const second = assessIdentityConfidence({
		...base,
		verifiedIdentityRef: "binding-two",
	});
	assert.notEqual(first.stableActorRef, second.stableActorRef);
});
