/**
 * Research Chat credits: a prepaid balance per account, kept as a ledger.
 *
 * Every change to a balance is one ledger row: a purchase adds money, a charge
 * takes the cost of one model call. The balance is the sum of the rows, kept
 * alongside them in the same transaction so it can be read without summing.
 *
 * A model call first places a hold on part of the balance, so calls running at
 * the same time cannot spend the same money twice. When the call answers, the
 * hold is replaced by a charge for what it actually cost. A call can cost more
 * than its hold; the charge is still taken in full (the provider has billed
 * it), so a balance can end slightly below zero, and no new hold is granted
 * until a top-up covers it. Holds expire, so a call whose server stopped
 * mid-way does not hold money forever.
 *
 * Purchases are keyed by their payment reference and charges by their hold, so
 * a payment notice delivered twice, or a charge retried, changes the balance
 * once.
 *
 * Amounts are whole micro-dollars (1/1,000,000 USD): one model call can cost a
 * fraction of a cent.
 *
 * Production keeps the ledger in PostgreSQL; development without a database
 * and tests use memory.
 */

import { randomBytes } from "node:crypto";
import type { Pool, PoolClient } from "./pg-storage.js";

export type ResearchLedgerKind = "purchase" | "charge";

export type ResearchLedgerEntry = {
	id: string;
	userId: string;
	kind: ResearchLedgerKind;
	/** Positive for a purchase, zero or negative for a charge. */
	amountMicros: number;
	/** The payment reference of a purchase, or the hold of a charge. */
	ref: string;
	detail: Record<string, unknown> | null;
	createdAt: number;
};

export type ResearchBalance = {
	balanceMicros: number;
	/** Money held by calls still running. */
	heldMicros: number;
	/** What a new hold may take: the balance less what is held. */
	availableMicros: number;
};

export type ResearchHoldResult =
	| { ok: true; holdId: string; balance: ResearchBalance }
	| { ok: false; balance: ResearchBalance };

export type ResearchCreditStore = {
	balance(userId: string): Promise<ResearchBalance>;
	/**
	 * Adds a purchase. `applied` is false when this reference was already
	 * recorded, and the balance is then unchanged.
	 */
	purchase(
		userId: string,
		amountMicros: number,
		ref: string,
		detail?: Record<string, unknown>,
	): Promise<{ applied: boolean; balance: ResearchBalance }>;
	/** Holds money for one call, or refuses when too little is available. */
	hold(userId: string, amountMicros: number): Promise<ResearchHoldResult>;
	/**
	 * Replaces a hold with the call's charge. Settling the same hold again
	 * charges nothing more.
	 */
	settle(
		userId: string,
		holdId: string,
		chargeMicros: number,
		detail?: Record<string, unknown>,
	): Promise<ResearchBalance>;
	/** Drops a hold without a charge, when the call was not answered. */
	release(userId: string, holdId: string): Promise<void>;
	/** The account's ledger rows, newest first. */
	history(userId: string, limit: number): Promise<ResearchLedgerEntry[]>;
};

/** How long a hold counts against the balance unless settled or released. */
export const DEFAULT_RESEARCH_HOLD_TTL_MS = 15 * 60 * 1_000;

function wholeMicros(value: number, name: string, minimum: number): number {
	if (!Number.isSafeInteger(value) || value < minimum)
		throw new Error(
			`${name} must be a whole number of micro-dollars, at least ${minimum}`,
		);
	return value;
}

function nonEmpty(value: string, name: string): string {
	if (typeof value !== "string" || !value.trim())
		throw new Error(`${name} is required`);
	return value;
}

function newHoldId(): string {
	return `hold_${randomBytes(12).toString("hex")}`;
}

function balanceOf(balanceMicros: number, heldMicros: number): ResearchBalance {
	return {
		balanceMicros,
		heldMicros,
		availableMicros: balanceMicros - heldMicros,
	};
}

export function memoryResearchCreditStore(
	options: { holdTtlMs?: number; now?: () => number } = {},
): ResearchCreditStore {
	const holdTtlMs = options.holdTtlMs ?? DEFAULT_RESEARCH_HOLD_TTL_MS;
	const now = options.now ?? Date.now;
	const balances = new Map<string, number>();
	const ledger: ResearchLedgerEntry[] = [];
	const refs = new Set<string>();
	const holds = new Map<
		string,
		{ userId: string; amountMicros: number; expiresAt: number }
	>();
	let nextId = 1;

	function held(userId: string): number {
		let total = 0;
		const at = now();
		for (const [id, hold] of holds) {
			if (hold.expiresAt <= at) holds.delete(id);
			else if (hold.userId === userId) total += hold.amountMicros;
		}
		return total;
	}
	const current = (userId: string) =>
		balanceOf(balances.get(userId) ?? 0, held(userId));

	function record(
		userId: string,
		kind: ResearchLedgerKind,
		amountMicros: number,
		ref: string,
		detail: Record<string, unknown> | undefined,
	): boolean {
		const key = `${kind}\u0000${ref}`;
		if (refs.has(key)) return false;
		refs.add(key);
		ledger.push({
			id: String(nextId++),
			userId,
			kind,
			amountMicros,
			ref,
			detail: detail ?? null,
			createdAt: now(),
		});
		balances.set(userId, (balances.get(userId) ?? 0) + amountMicros);
		return true;
	}

	return {
		async balance(userId) {
			return current(userId);
		},
		async purchase(userId, amountMicros, ref, detail) {
			wholeMicros(amountMicros, "A purchase", 1);
			const applied = record(
				nonEmpty(userId, "Account"),
				"purchase",
				amountMicros,
				nonEmpty(ref, "Payment reference"),
				detail,
			);
			return { applied, balance: current(userId) };
		},
		async hold(userId, amountMicros) {
			wholeMicros(amountMicros, "A hold", 1);
			const before = current(nonEmpty(userId, "Account"));
			if (before.availableMicros < amountMicros)
				return { ok: false, balance: before };
			const holdId = newHoldId();
			holds.set(holdId, { userId, amountMicros, expiresAt: now() + holdTtlMs });
			return { ok: true, holdId, balance: current(userId) };
		},
		async settle(userId, holdId, chargeMicros, detail) {
			wholeMicros(chargeMicros, "A charge", 0);
			const hold = holds.get(holdId);
			if (hold && hold.userId === userId) holds.delete(holdId);
			record(
				nonEmpty(userId, "Account"),
				"charge",
				-chargeMicros,
				nonEmpty(holdId, "Hold"),
				detail,
			);
			return current(userId);
		},
		async release(userId, holdId) {
			const hold = holds.get(holdId);
			if (hold && hold.userId === userId) holds.delete(holdId);
		},
		async history(userId, limit) {
			const rows = Math.max(0, Math.floor(limit));
			if (!rows) return [];
			return ledger
				.filter((entry) => entry.userId === userId)
				.slice(-rows)
				.reverse();
		},
	};
}

// ─── PostgreSQL ─────────────────────────────────────────────────────────────

export async function prepareResearchCreditTables(pool: Pool): Promise<void> {
	await pool.query(`
		CREATE TABLE IF NOT EXISTS sentinel_research_accounts (
			user_id text PRIMARY KEY,
			balance_micros bigint NOT NULL DEFAULT 0,
			updated_at timestamptz NOT NULL DEFAULT now()
		);
		CREATE TABLE IF NOT EXISTS sentinel_research_ledger (
			id bigserial PRIMARY KEY,
			user_id text NOT NULL,
			kind text NOT NULL CHECK (kind IN ('purchase', 'charge')),
			amount_micros bigint NOT NULL,
			ref text NOT NULL,
			detail jsonb,
			created_at timestamptz NOT NULL DEFAULT now(),
			CHECK (
				(kind = 'purchase' AND amount_micros > 0)
				OR (kind = 'charge' AND amount_micros <= 0)
			)
		);
		CREATE UNIQUE INDEX IF NOT EXISTS sentinel_research_ledger_ref
			ON sentinel_research_ledger (kind, ref);
		CREATE INDEX IF NOT EXISTS sentinel_research_ledger_user
			ON sentinel_research_ledger (user_id, id DESC);
		CREATE TABLE IF NOT EXISTS sentinel_research_holds (
			id text PRIMARY KEY,
			user_id text NOT NULL,
			amount_micros bigint NOT NULL CHECK (amount_micros > 0),
			expires_at timestamptz NOT NULL
		);
		CREATE INDEX IF NOT EXISTS sentinel_research_holds_user
			ON sentinel_research_holds (user_id);
		REVOKE ALL ON sentinel_research_accounts FROM PUBLIC;
		REVOKE ALL ON sentinel_research_ledger FROM PUBLIC;
		REVOKE ALL ON sentinel_research_holds FROM PUBLIC;
	`);
}

async function inTransaction<T>(
	pool: Pool,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const client = await pool.connect();
	let began = false;
	try {
		await client.query("BEGIN");
		began = true;
		const result = await fn(client);
		await client.query("COMMIT");
		return result;
	} catch (error) {
		if (began) await client.query("ROLLBACK").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

/** Locks the account's row (creating it if new) and returns its balance. */
async function lockAccount(
	client: PoolClient,
	userId: string,
): Promise<number> {
	await client.query(
		`INSERT INTO sentinel_research_accounts (user_id) VALUES ($1)
		 ON CONFLICT (user_id) DO NOTHING`,
		[userId],
	);
	const row = await client.query<{ balance_micros: string }>(
		"SELECT balance_micros FROM sentinel_research_accounts WHERE user_id = $1 FOR UPDATE",
		[userId],
	);
	return Number(row.rows[0]?.balance_micros ?? 0);
}

async function heldFor(client: PoolClient | Pool, userId: string) {
	const row = await client.query<{ held: string }>(
		`SELECT COALESCE(SUM(amount_micros), 0) AS held FROM sentinel_research_holds
		 WHERE user_id = $1 AND expires_at > now()`,
		[userId],
	);
	return Number(row.rows[0]?.held ?? 0);
}

/** Adds a ledger row unless its reference is known; true when it was added. */
async function insertEntry(
	client: PoolClient,
	userId: string,
	kind: ResearchLedgerKind,
	amountMicros: number,
	ref: string,
	detail: Record<string, unknown> | undefined,
): Promise<boolean> {
	const inserted = await client.query(
		`INSERT INTO sentinel_research_ledger (user_id, kind, amount_micros, ref, detail)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (kind, ref) DO NOTHING
		 RETURNING id`,
		[userId, kind, amountMicros, ref, detail ? JSON.stringify(detail) : null],
	);
	if (!inserted.rows.length) return false;
	await client.query(
		`UPDATE sentinel_research_accounts
		 SET balance_micros = balance_micros + $2, updated_at = now()
		 WHERE user_id = $1`,
		[userId, amountMicros],
	);
	return true;
}

/** Call prepareResearchCreditTables once at start-up first. */
export function pgResearchCreditStore(
	pool: Pool,
	options: { holdTtlMs?: number } = {},
): ResearchCreditStore {
	const holdTtlMs = options.holdTtlMs ?? DEFAULT_RESEARCH_HOLD_TTL_MS;

	async function balanceIn(client: PoolClient | Pool, userId: string) {
		const row = await client.query<{ balance_micros: string }>(
			"SELECT balance_micros FROM sentinel_research_accounts WHERE user_id = $1",
			[userId],
		);
		return balanceOf(
			Number(row.rows[0]?.balance_micros ?? 0),
			await heldFor(client, userId),
		);
	}

	return {
		balance: (userId) => balanceIn(pool, userId),
		purchase(userId, amountMicros, ref, detail) {
			wholeMicros(amountMicros, "A purchase", 1);
			nonEmpty(userId, "Account");
			nonEmpty(ref, "Payment reference");
			return inTransaction(pool, async (client) => {
				await lockAccount(client, userId);
				const applied = await insertEntry(
					client,
					userId,
					"purchase",
					amountMicros,
					ref,
					detail,
				);
				return { applied, balance: await balanceIn(client, userId) };
			});
		},
		hold(userId, amountMicros) {
			wholeMicros(amountMicros, "A hold", 1);
			nonEmpty(userId, "Account");
			return inTransaction(pool, async (client) => {
				const balanceMicros = await lockAccount(client, userId);
				await client.query(
					"DELETE FROM sentinel_research_holds WHERE user_id = $1 AND expires_at <= now()",
					[userId],
				);
				const before = balanceOf(balanceMicros, await heldFor(client, userId));
				if (before.availableMicros < amountMicros)
					return { ok: false as const, balance: before };
				const holdId = newHoldId();
				await client.query(
					`INSERT INTO sentinel_research_holds (id, user_id, amount_micros, expires_at)
					 VALUES ($1, $2, $3, now() + make_interval(secs => $4::double precision / 1000))`,
					[holdId, userId, amountMicros, holdTtlMs],
				);
				return {
					ok: true as const,
					holdId,
					balance: balanceOf(balanceMicros, before.heldMicros + amountMicros),
				};
			});
		},
		settle(userId, holdId, chargeMicros, detail) {
			wholeMicros(chargeMicros, "A charge", 0);
			nonEmpty(userId, "Account");
			nonEmpty(holdId, "Hold");
			return inTransaction(pool, async (client) => {
				await lockAccount(client, userId);
				await client.query(
					"DELETE FROM sentinel_research_holds WHERE id = $1 AND user_id = $2",
					[holdId, userId],
				);
				await insertEntry(
					client,
					userId,
					"charge",
					-chargeMicros,
					holdId,
					detail,
				);
				return balanceIn(client, userId);
			});
		},
		async release(userId, holdId) {
			await pool.query(
				"DELETE FROM sentinel_research_holds WHERE id = $1 AND user_id = $2",
				[holdId, userId],
			);
		},
		async history(userId, limit) {
			const rows = await pool.query<{
				id: string;
				user_id: string;
				kind: ResearchLedgerKind;
				amount_micros: string;
				ref: string;
				detail: Record<string, unknown> | null;
				created_at: Date;
			}>(
				`SELECT id, user_id, kind, amount_micros, ref, detail, created_at
				 FROM sentinel_research_ledger WHERE user_id = $1
				 ORDER BY id DESC LIMIT $2`,
				[userId, Math.max(0, Math.floor(limit))],
			);
			return rows.rows.map((row) => ({
				id: String(row.id),
				userId: row.user_id,
				kind: row.kind,
				amountMicros: Number(row.amount_micros),
				ref: row.ref,
				detail: row.detail,
				createdAt: new Date(row.created_at).getTime(),
			}));
		},
	};
}
