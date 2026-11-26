/**
 * Checks on a real PostgreSQL database that Research Chat credits keep their
 * rules where the memory store cannot prove them: a payment notice delivered
 * twice (or many times at once) credits once, holds taken at the same time
 * never spend more than the balance, a hold settles once, an expired hold stops
 * counting, desk tokens resolve and revoke, Research MCP sign-ins rotate their
 * refresh token once under concurrent refreshes, end when a replaced token is
 * presented again and expire their access tokens, and an API-credit top-up
 * with a Checkout Session id is credited once.
 *
 * Run with npm run verify:research-credits-postgres against a throwaway
 * database whose name contains test, verify, verification or isolated, as a
 * NOSUPERUSER NOBYPASSRLS role. It creates its tables if missing and removes
 * only the rows it wrote.
 */

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import {
	pgResearchCreditStore,
	prepareResearchCreditTables,
} from "../src/research-credits.js";
import {
	pgResearchDeskTokenStore,
	prepareResearchDeskTokenTable,
} from "../src/research-desk-tokens.js";
import {
	pgResearchOAuthStore,
	prepareResearchOAuthTable,
} from "../src/research-oauth.js";
import {
	addCreditsAuthoritative,
	createEmailUserAuthoritative,
	deleteUserAuthoritative,
	getUserByIdAuthoritative,
} from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for research-credit verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Research-credit verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);

const suffix = randomUUID().slice(0, 8);
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");
const userId = `verify-research-${suffix}`;
const sessionRef = `cs_verify_${suffix}`;
let apiUserId: string | undefined;

try {
	const role = await assertPostgresRuntimeRoleSafe(pool);
	await prepareResearchCreditTables(pool);
	await prepareResearchDeskTokenTable(pool);
	await prepareResearchOAuthTable(pool);
	const credits = pgResearchCreditStore(pool);

	// A notice delivered many times at once credits once.
	const deliveries = await Promise.all(
		Array.from({ length: 12 }, () =>
			credits.purchase(userId, 5_000_000, sessionRef, { verify: true }),
		),
	);
	assert.equal(deliveries.filter((d) => d.applied).length, 1);
	assert.equal((await credits.balance(userId)).balanceMicros, 5_000_000);

	// Holds taken at the same time never exceed the balance: 5,000,000 covers
	// exactly five holds of 1,000,000.
	const holds = await Promise.all(
		Array.from({ length: 20 }, () => credits.hold(userId, 1_000_000)),
	);
	const granted = holds.filter((h) => h.ok);
	assert.equal(granted.length, 5, "only what is available may be held");
	assert.equal((await credits.balance(userId)).availableMicros, 0);

	// Settling charges once; releasing gives the rest back.
	const [first, ...rest] = granted;
	assert.ok(first?.ok);
	await Promise.all([
		credits.settle(userId, first.holdId, 6_000, { model: "verify" }),
		credits.settle(userId, first.holdId, 6_000, { model: "verify" }),
	]);
	for (const hold of rest)
		if (hold.ok) await credits.release(userId, hold.holdId);
	assert.deepEqual(await credits.balance(userId), {
		balanceMicros: 4_994_000,
		heldMicros: 0,
		availableMicros: 4_994_000,
	});
	const history = await credits.history(userId, 10);
	assert.deepEqual(
		history.map((row) => [row.kind, row.amountMicros]),
		[
			["charge", -6_000],
			["purchase", 5_000_000],
		],
	);

	// An expired hold stops counting.
	const brief = pgResearchCreditStore(pool, { holdTtlMs: 50 });
	assert.ok((await brief.hold(userId, 1_000_000)).ok);
	await sleep(200);
	assert.equal((await brief.balance(userId)).heldMicros, 0);

	// Desk tokens.
	const tokens = pgResearchDeskTokenStore(pool);
	const issued = await tokens.issue(userId);
	const second = await tokens.issue(userId);
	assert.equal(await tokens.resolve(issued.token), userId);
	assert.equal(await tokens.resolve(`${issued.token}x`), null);
	assert.equal(await tokens.revoke(userId, issued.id), true);
	assert.equal(await tokens.resolve(issued.token), null);
	assert.equal(await tokens.resolve(second.token), userId);
	assert.equal(await tokens.revokeAllForUser(userId), 1);
	assert.equal(await tokens.resolve(second.token), null);

	// Research MCP sign-ins: a refresh token rotates once however many refreshes
	// race; the token it replaced, presented after the grace, ends the sign-in;
	// an access token stops at its expiry; revoking ends one, then all.
	const signIns = pgResearchOAuthStore(pool, {
		accessTtlMs: 400,
		reuseGraceMs: 50,
	});
	const grant = {
		userId,
		clientId: "https://client.verify.test/client.json",
		clientName: "Verifier",
		scope: "research",
		resource: "https://sentinel.verify.test/research/mcp",
	};
	const signedIn = await signIns.create(grant);
	assert.deepEqual(await signIns.resolveAccess(signedIn.accessToken), {
		userId,
		resource: grant.resource,
	});
	const raced = await Promise.all(
		Array.from({ length: 10 }, () =>
			signIns.refresh(signedIn.refreshToken, grant.clientId),
		),
	);
	const winners = raced.filter((r) => r !== null);
	assert.equal(winners.length, 1, "one of 10 concurrent refreshes rotates");
	const rotated = winners[0] as NonNullable<(typeof winners)[0]>;
	assert.equal(await signIns.resolveAccess(signedIn.accessToken), null);
	assert.equal(
		await signIns.refresh(
			rotated.refreshToken,
			"https://other.verify.test/c.json",
		),
		null,
		"another client's refresh is refused",
	);
	assert.ok(await signIns.resolveAccess(rotated.accessToken));
	await sleep(500);
	assert.equal(
		await signIns.resolveAccess(rotated.accessToken),
		null,
		"the access token expired",
	);
	assert.equal(
		await signIns.refresh(signedIn.refreshToken, grant.clientId),
		null,
	);
	assert.equal(
		await signIns.refresh(rotated.refreshToken, grant.clientId),
		null,
		"the replaced token, past the grace, ended the sign-in",
	);
	assert.deepEqual(await signIns.list(userId), []);
	const kept = await signIns.create(grant);
	await signIns.create(grant);
	const listed = await signIns.list(userId);
	assert.equal(listed.length, 2);
	assert.equal(await signIns.revoke(userId, kept.grantId), true);
	assert.equal(await signIns.revoke("someone-else", listed[0].id), false);
	assert.equal(await signIns.revokeAllForUser(userId), 1);
	assert.equal(await signIns.resolveAccess(kept.accessToken), null);

	// An API-credit top-up keyed by its Checkout Session credits once, even when
	// its notices arrive together.
	const apiUser = await createEmailUserAuthoritative(
		`research-credits-${suffix}@example.test`,
	);
	apiUserId = apiUser.id;
	const apiRef = `cs_verify_api_${suffix}`;
	await Promise.all(
		Array.from({ length: 8 }, () =>
			addCreditsAuthoritative(apiUser.apiKey, 2_000, { fulfilmentRef: apiRef }),
		),
	);
	assert.equal(
		(await getUserByIdAuthoritative(apiUser.id))?.creditsCents,
		2_000,
	);

	console.log(
		JSON.stringify({
			ok: true,
			role: role.roleName,
			database: verificationDatabase,
			checks: [
				"purchase credited once across 12 concurrent deliveries",
				"5 of 20 concurrent holds granted on a balance of exactly 5",
				"concurrent settles of one hold charged once",
				"expired hold stopped counting",
				"desk tokens resolve, revoke one, revoke all",
				"1 of 10 concurrent refreshes rotated a sign-in; a replaced token past the grace ended it; access expired; revoke one, revoke all",
				"API-credit top-up credited once across 8 concurrent deliveries",
			],
		}),
	);
} finally {
	await pool.query("DELETE FROM sentinel_research_ledger WHERE user_id = $1", [
		userId,
	]);
	await pool.query("DELETE FROM sentinel_research_holds WHERE user_id = $1", [
		userId,
	]);
	await pool.query(
		"DELETE FROM sentinel_research_accounts WHERE user_id = $1",
		[userId],
	);
	await pool.query(
		"DELETE FROM sentinel_research_desk_tokens WHERE user_id = $1",
		[userId],
	);
	await pool.query(
		"DELETE FROM sentinel_research_oauth_grants WHERE user_id = $1",
		[userId],
	);
	if (apiUserId) {
		await pool.query(
			"DELETE FROM rep_stripe_fulfilments WHERE checkout_session_id = $1",
			[`cs_verify_api_${suffix}`],
		);
		await deleteUserAuthoritative(apiUserId);
	}
	await pool.end();
}
