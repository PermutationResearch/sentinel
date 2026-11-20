/**
 * Faker-backed operators for reversible pseudonymisation.
 *
 * Each operator is seeded deterministically from (session_key, real_value)
 * so the same real value always maps to the same pseudonym within a session.
 */

import { createHmac } from "node:crypto";
import type { Span } from "../detector.js";
import type { VaultState } from "../vault.js";
import type { Operator } from "./redact.js";

// ─── Lazy faker import (ESM-safe) ────────────────────────────────────────────

let _faker: typeof import("@faker-js/faker").faker | null = null;

async function getFaker() {
	if (!_faker) {
		const mod = await import("@faker-js/faker");
		_faker = mod.faker;
	}
	return _faker;
}

// Synchronous fallback when faker is unavailable (e.g. test env without install)
function fallbackPseudo(label: string, text: string): string {
	return `[${label}_${text.slice(0, 4).replace(/\s+/g, "_").toUpperCase()}]`;
}

// ─── Seed derivation ─────────────────────────────────────────────────────────

function deriveInt(sessionKey: Buffer, real: string): number {
	const digest = createHmac("sha256", sessionKey).update(real, "utf8").digest();
	return digest.readUInt32BE(0);
}

// ─── Base class ──────────────────────────────────────────────────────────────

abstract class FakerOperator implements Operator {
	abstract readonly label: string;
	abstract mintSync(seed: number): string;

	apply(span: Span, vault: VaultState): string {
		const cached = vault.getPseudonym(this.label, span.text);
		if (cached) return cached;

		const seed = deriveInt(vault.sessionKey, span.text);
		const pseudo = this.mintSync(seed);
		vault.remember(this.label, span.text, pseudo, true);
		return pseudo;
	}
}

// ─── Name lists for synchronous generation ───────────────────────────────────

const FIRST_NAMES = [
	"Alice",
	"Bob",
	"Carol",
	"David",
	"Eve",
	"Frank",
	"Grace",
	"Henry",
	"Isla",
	"Jack",
	"Karen",
	"Leo",
	"Maya",
	"Nate",
	"Olivia",
	"Paul",
	"Quinn",
	"Rosa",
	"Sam",
	"Tina",
	"Uma",
	"Victor",
	"Wendy",
	"Xander",
	"Yara",
	"Zoe",
];

const LAST_NAMES = [
	"Adams",
	"Baker",
	"Clark",
	"Davis",
	"Evans",
	"Fisher",
	"Garcia",
	"Harris",
	"Ingram",
	"Jones",
	"King",
	"Lewis",
	"Moore",
	"Nelson",
	"Owen",
	"Parker",
	"Quinn",
	"Roberts",
	"Smith",
	"Taylor",
	"Underhill",
	"Vance",
	"Walker",
	"Xavier",
	"Young",
	"Zhang",
];

const EMAIL_DOMAINS = [
	"example.com",
	"mail.test",
	"inbox.test",
	"demo.net",
	"sample.org",
];

const TLD = ["com", "net", "org", "io", "co"];

// ─── Concrete operators ───────────────────────────────────────────────────────

export class PersonOperator extends FakerOperator {
	readonly label = "PERSON";

	mintSync(seed: number): string {
		const first = FIRST_NAMES[seed % FIRST_NAMES.length];
		const last = LAST_NAMES[(seed >>> 8) % LAST_NAMES.length];
		return `${first} ${last}`;
	}
}

export class EmailOperator extends FakerOperator {
	readonly label = "EMAIL";

	mintSync(seed: number): string {
		const first = FIRST_NAMES[seed % FIRST_NAMES.length].toLowerCase();
		const last = LAST_NAMES[(seed >>> 8) % LAST_NAMES.length].toLowerCase();
		const domain = EMAIL_DOMAINS[(seed >>> 16) % EMAIL_DOMAINS.length];
		return `${first}.${last}@${domain}`;
	}
}

export class PhoneOperator extends FakerOperator {
	readonly label = "PHONE";

	mintSync(seed: number): string {
		const area = 200 + (seed % 800);
		const mid = 100 + ((seed >>> 10) % 900);
		const last = 1000 + ((seed >>> 20) % 9000);
		return `${area}-${mid}-${last}`;
	}
}

export class UrlOperator extends FakerOperator {
	readonly label = "URL";

	mintSync(seed: number): string {
		const word1 = LAST_NAMES[seed % LAST_NAMES.length].toLowerCase();
		const word2 = FIRST_NAMES[(seed >>> 8) % FIRST_NAMES.length].toLowerCase();
		const tld = TLD[(seed >>> 16) % TLD.length];
		return `https://${word1}-${word2}.${tld}`;
	}
}

export class IpOperator extends FakerOperator {
	readonly label = "IP_ADDRESS";

	mintSync(seed: number): string {
		// Use non-routable ranges: 192.168.x.x
		const c = (seed >>> 8) & 0xff;
		const d = seed & 0xff;
		return `192.168.${c}.${d || 1}`;
	}
}

export class CreditCardOperator extends FakerOperator {
	readonly label = "CREDIT_CARD";

	mintSync(seed: number): string {
		// 16-digit number starting with 4 (Visa-like test number)
		const part = (n: number) => String(n & 0xffff).padStart(4, "0");
		return `4${part(seed >>> 1).slice(1)}-${part(seed >>> 5)}-${part(seed >>> 9)}-${part(seed >>> 13)}`;
	}
}

export class SsnOperator extends FakerOperator {
	readonly label = "SSN";

	mintSync(seed: number): string {
		const a = String((seed % 899) + 100).padStart(3, "0");
		const b = String(((seed >>> 8) % 99) + 1).padStart(2, "0");
		const c = String(((seed >>> 16) % 9999) + 1).padStart(4, "0");
		return `${a}-${b}-${c}`;
	}
}

export class AccountNumberOperator extends FakerOperator {
	readonly label = "ACCOUNT_NUMBER";

	mintSync(seed: number): string {
		return `ACCT${String(seed & 0xffffff).padStart(8, "0")}`;
	}
}

// ─── Async mint (uses real faker when available) ──────────────────────────────

export async function mintWithFaker(
	label: string,
	seed: number,
): Promise<string> {
	try {
		const faker = await getFaker();
		faker.seed(seed);
		switch (label) {
			case "PERSON":
				return faker.person.fullName();
			case "EMAIL":
				return faker.internet.email();
			case "PHONE":
				return faker.phone.number();
			case "URL":
				return faker.internet.url();
			case "IP_ADDRESS":
				return faker.internet.ip();
			case "CREDIT_CARD":
				return faker.finance.creditCardNumber();
			case "SSN":
				return (
					faker.string.numeric({ length: 3 }) +
					"-" +
					faker.string.numeric({ length: 2 }) +
					"-" +
					faker.string.numeric({ length: 4 })
				);
			default:
				return fallbackPseudo(label, String(seed));
		}
	} catch {
		return fallbackPseudo(label, String(seed));
	}
}
