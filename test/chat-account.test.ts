import assert from "node:assert/strict";
import test from "node:test";
import { Hono } from "hono";
import {
	type ChatAccountDeps,
	createChatAccountRouter,
} from "../src/routes/chat-account.js";
import type { HonoEnv } from "../src/types.js";
import type { DeleteUserResult } from "../src/user-authority.js";
import type { User } from "../src/user-types.js";

// The stores are stand-ins at the deps boundary: these tests cover the
// route's own rules. The PostgreSQL deletion itself is checked by
// scripts/verify-chat-account-deletion-postgres.ts.

function harness(
	options: {
		user?: Partial<User> | null;
		inOrganization?: boolean;
		deleteResult?: DeleteUserResult;
		/** The account store fails, e.g. Stripe refused to delete the customer. */
		deleteFails?: boolean;
	} = {},
) {
	const calls: string[] = [];
	const user = {
		id: "u1",
		apiKey: "rep_user",
		email: "person@example.test",
		plan: "free",
		...options.user,
	} as User;
	const deps: ChatAccountDeps = {
		inOrganization: async () => options.inOrganization ?? false,
		removePasskeys: async (userId) => {
			calls.push(`passkeys:${userId}`);
			return 2;
		},
		deleteUser: async (userId) => {
			calls.push(`user:${userId}`);
			if (options.deleteFails) throw new Error("payment provider unavailable");
			return options.deleteResult ?? { deleted: true };
		},
		endSession: () => {
			calls.push("signed-out");
		},
	};
	const app = new Hono<HonoEnv>();
	app.use("*", async (c, next) => {
		if (options.user !== null) c.set("user", user);
		await next();
	});
	app.route("/chat", createChatAccountRouter(deps));
	const remove = (confirmEmail?: string) =>
		app.request("/chat/account/delete", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(confirmEmail === undefined ? {} : { confirmEmail }),
		});
	return { calls, remove };
}

test("deleting needs the account's email typed again", async () => {
	for (const typed of [undefined, "", "someone@example.test"]) {
		const { calls, remove } = harness();
		const response = await remove(typed);
		assert.equal(response.status, 400, `typed ${String(typed)}`);
		assert.deepEqual(calls, [], "nothing is deleted");
	}
});

test("a confirmed deletion removes passkeys, then the account, then signs out", async () => {
	const { calls, remove } = harness();
	const response = await remove("  Person@Example.TEST ");
	assert.equal(response.status, 200);
	assert.deepEqual(await response.json(), { deleted: true });
	assert.deepEqual(calls, ["passkeys:u1", "user:u1", "signed-out"]);
});

test("an active paid plan must be cancelled first", async () => {
	const { calls, remove } = harness({
		user: { plan: "chat_plus", stripeSubscriptionId: "sub_1" },
	});
	const response = await remove("person@example.test");
	assert.equal(response.status, 409);
	assert.match(
		((await response.json()) as { error: string }).error,
		/Cancel your plan/,
	);
	assert.deepEqual(calls, []);
});

test("an account in an organization is not deleted here", async () => {
	const { calls, remove } = harness({ inOrganization: true });
	assert.equal((await remove("person@example.test")).status, 409);
	assert.deepEqual(calls, []);
});

test("a refusal from the account store is reported and keeps the session", async () => {
	const owner = harness({
		deleteResult: { deleted: false, reason: "owns_proxy_tokens" },
	});
	const refused = await owner.remove("person@example.test");
	assert.equal(refused.status, 409);
	assert.match(
		((await refused.json()) as { error: string }).error,
		/API tokens/,
	);
	assert.ok(!owner.calls.includes("signed-out"), "still signed in");

	const gone = harness({
		deleteResult: { deleted: false, reason: "not_found" },
	});
	assert.equal((await gone.remove("person@example.test")).status, 404);
});

test("deleting needs a signed-in account with an email address", async () => {
	assert.equal(
		(await harness({ user: null }).remove("person@example.test")).status,
		401,
	);
	const noEmail = harness({ user: { email: undefined } });
	assert.equal((await noEmail.remove("")).status, 400);
	assert.deepEqual(noEmail.calls, []);
});

test("a failure while deleting the account keeps the browser signed in", async () => {
	const { calls, remove } = harness({ deleteFails: true });
	const response = await remove("person@example.test");
	assert.equal(response.status, 500);
	assert.deepEqual(calls, ["passkeys:u1", "user:u1"], "never signed out");
});
