/**
 * Shared Hono type definitions.
 *
 * Import `HonoEnv` wherever you construct a typed Hono instance or write
 * middleware — this avoids the `c: any` anti-pattern.
 */

import type { ConsumeResult, User } from "./user-types.js";

/** Variables stored in Hono's `c.var` context during a request. */
export type AppVariables = {
	requestId: string;
	traceId: string;
	isAdmin?: boolean;
	user?: User;
	proxyToken?: {
		tokenId: string;
		organizationId: string;
		ownerUserId: string;
		ownerPrincipalRef: string;
		scopes: string[];
		environment: string;
	};
	authMethod?: "privy";
	quota?: ConsumeResult;
	probationAgentId?: number;
};

/** Hono environment generic — pass to `new Hono<HonoEnv>()` and middleware. */
export type HonoEnv = { Variables: AppVariables };
