/**
 * Account deletion — POST /chat/account/delete
 *
 * A signed-in person deletes their own account, typing their email address
 * again so that a stray click cannot do it. Their passkeys go first, then the
 * account itself (email, keys, sign-in sessions, two-factor codes; see
 * deleteUserAuthoritative), and the browser is signed out. Chats were never
 * on the server: they live in the browser, which clears them.
 *
 * Passkeys go before the account so that a refusal from the account store
 * cannot leave passkeys behind for an account that no longer exists; at worst
 * a refused deletion has removed passkeys the person can add again.
 *
 * Refused while a paid plan is active (cancelling it in Manage subscription
 * stops Stripe charging first) and for an account that belongs to an
 * organization, whose records are not this page's to remove.
 */

import { type Context, Hono } from "hono";
import type { HonoEnv } from "../types.js";
import type { DeleteUserResult } from "../user-authority.js";
import type { User } from "../user-types.js";
import { errorResponse } from "../utils/error-response.js";

export type ChatAccountDeps = {
	/** Whether this account holds a role in an organization. */
	inOrganization: (user: User) => Promise<boolean>;
	removePasskeys: (userId: string) => Promise<number>;
	deleteUser: (userId: string) => Promise<DeleteUserResult>;
	/** Signs this browser out. */
	endSession: (c: Context<HonoEnv>) => void;
};

export function createChatAccountRouter(deps: ChatAccountDeps): Hono<HonoEnv> {
	const router = new Hono<HonoEnv>();

	router.post("/account/delete", async (c) => {
		const user = c.get("user");
		if (!user) return errorResponse(c, 401, "Sign in to delete your account");
		if (!user.email)
			return errorResponse(
				c,
				400,
				"This account has no email address to confirm with; contact support",
			);
		const body = await c.req.json().catch(() => null);
		const typed =
			typeof body?.confirmEmail === "string"
				? body.confirmEmail.trim().toLowerCase()
				: "";
		if (typed !== user.email.toLowerCase())
			return errorResponse(c, 400, "Type your email address to confirm");
		if (user.stripeSubscriptionId && user.plan !== "free")
			return errorResponse(
				c,
				409,
				"Cancel your plan in Manage subscription first, then delete the account",
			);
		if (await deps.inOrganization(user))
			return errorResponse(
				c,
				409,
				"This account belongs to an organization; ask its administrator or support to remove it",
			);

		await deps.removePasskeys(user.id);
		const result = await deps.deleteUser(user.id);
		if (!result.deleted)
			return result.reason === "owns_proxy_tokens"
				? errorResponse(
						c,
						409,
						"This account manages API tokens for an organization; contact support to remove it",
					)
				: errorResponse(c, 404, "This account no longer exists");
		deps.endSession(c);
		return c.json({ deleted: true });
	});

	return router;
}
