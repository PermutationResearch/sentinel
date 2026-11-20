/**
 * probe/domain-verification.ts — Cryptographic domain-ownership proof gate.
 *
 * Active probing fires real exploit payloads at a live third-party API. A
 * self-attested "authorized: true" checkbox is not proof. Before any active
 * probe runs, the caller must prove they control the target domain via one of:
 *
 *   1. DNS TXT  — `_sentinel-challenge.<domain>` = <token>
 *   2. Well-known file — `https://<domain>/.well-known/sentinel-verification.txt`
 *
 * The token is a deterministic HMAC over (ownerId, domain) so the caller can
 * set it once and it stays stable across restarts. Passive/doc probing does NOT
 * require verification — it only reads public docs and is the free wedge.
 */

import { createHmac, timingSafeEqual } from "node:crypto";
import { resolveTxt } from "node:dns/promises";
import { isIP } from "node:net";
import {
	assertSafeProbeTarget,
	fetchPinnedUrl,
	isPrivateOrLocalIp,
} from "../helpers/dns-safety.js";

const DEV_MODE = process.env.DEV_MODE === "true";

export const WELL_KNOWN_PATH = "/.well-known/sentinel-verification.txt";
export const DNS_CHALLENGE_PREFIX = "_sentinel-challenge";

/** Stable HMAC secret. config.ts enforces presence in production at startup. */
function verificationSecret(): string {
	const explicit = (process.env.PROBE_VERIFICATION_SECRET ?? "").trim();
	if (explicit) return explicit;
	if (DEV_MODE) return "dev-probe-verification-secret-stable";
	// Defense-in-depth: production startup validation should have caught this.
	throw new Error("PROBE_VERIFICATION_SECRET is not configured");
}

/**
 * Reduce a URL or raw host to Sentinel's verification host scope.
 *
 * Scope is exact-host after lowercasing, dot trimming, and one leading "www."
 * collapse. This intentionally does not reduce subdomains to an eTLD+1.
 */
export function normalizeDomain(input: string): string {
	let host = input.trim().toLowerCase();
	try {
		if (host.includes("://")) host = new URL(host).hostname;
		else if (host.includes("/")) host = new URL(`https://${host}`).hostname;
	} catch {
		/* not a URL — treat as a raw host below */
	}
	host = host.replace(/^\.+|\.+$/g, "");
	if (host.startsWith("www.")) host = host.slice(4);
	return host;
}

/** Deterministic per-(owner, domain) verification token. */
export function expectedVerificationToken(
	ownerId: string,
	domain: string,
): string {
	const d = normalizeDomain(domain);
	return (
		"sentinel-verify-" +
		createHmac("sha256", verificationSecret())
			.update(`${ownerId}\n${d}`)
			.digest("hex")
			.slice(0, 40)
	);
}

function tokenEquals(a: string, b: string): boolean {
	const ab = Buffer.from(a);
	const bb = Buffer.from(b);
	if (ab.length !== bb.length) return false;
	return timingSafeEqual(ab, bb);
}

/** True for targets that bypass verification in DEV_MODE (local testing/pilots). */
export function isDevBypassDomain(domain: string): boolean {
	if (!devBypassEnabled()) return false;
	const d = normalizeDomain(domain);
	const ipVersion = isIP(d);
	return (
		d === "localhost" ||
		d.endsWith(".localhost") ||
		d.endsWith(".local") ||
		(ipVersion !== 0 && isPrivateOrLocalIp(d))
	);
}

function devBypassEnabled(): boolean {
	if (!DEV_MODE) return false;
	try {
		const base = new URL(process.env.BASE_URL ?? "http://localhost");
		const host = base.hostname.toLowerCase();
		return (
			host === "localhost" ||
			host.endsWith(".localhost") ||
			(isIP(host) !== 0 && isPrivateOrLocalIp(host))
		);
	} catch {
		return false;
	}
}

export type VerificationResult = {
	verified: boolean;
	method: "dns" | "well-known" | "dev-bypass" | null;
	domain: string;
	checked: { dns: boolean; wellKnown: boolean };
};

async function checkDnsTxt(domain: string, expected: string): Promise<boolean> {
	try {
		const records = await resolveTxt(`${DNS_CHALLENGE_PREFIX}.${domain}`);
		for (const chunks of records) {
			if (tokenEquals(chunks.join("").trim(), expected)) return true;
		}
	} catch {
		/* NXDOMAIN / no TXT record */
	}
	return false;
}

// Token is ~56 bytes; 8 KiB tolerates whitespace/BOM while bounding memory.
const WELL_KNOWN_MAX_BYTES = 8 * 1024;

async function checkWellKnown(
	domain: string,
	expected: string,
): Promise<boolean> {
	for (const scheme of ["https", "http"]) {
		const url = `${scheme}://${domain}${WELL_KNOWN_PATH}`;
		try {
			// assertSafeProbeTarget validates+resolves; fetchPinnedUrl then
			// connects to that *same* validated address (no second DNS
			// resolution), closing the DNS-rebinding TOCTOU. It performs no
			// redirect following, and maxBytes caps the response.
			const safeUrl = await assertSafeProbeTarget(url);
			const res = await fetchPinnedUrl(safeUrl, {
				kind: "probe",
				timeoutMs: 8_000,
				maxBytes: WELL_KNOWN_MAX_BYTES,
				headers: { "User-Agent": "Sentinel-DomainVerification/1.0" },
			});
			if (!res.ok) continue;
			const body = (await res.text()).trim().split(/\s+/)[0] ?? "";
			if (tokenEquals(body, expected)) return true;
		} catch {
			/* try next scheme */
		}
	}
	return false;
}

/** Resolve ownership: DEV bypass → DNS TXT → well-known file. */
export async function verifyDomainOwnership(
	ownerId: string,
	domainInput: string,
): Promise<VerificationResult> {
	const domain = normalizeDomain(domainInput);

	if (isDevBypassDomain(domain)) {
		return {
			verified: true,
			method: "dev-bypass",
			domain,
			checked: { dns: false, wellKnown: false },
		};
	}

	const expected = expectedVerificationToken(ownerId, domain);

	if (await checkDnsTxt(domain, expected)) {
		return {
			verified: true,
			method: "dns",
			domain,
			checked: { dns: true, wellKnown: false },
		};
	}
	const wkOk = await checkWellKnown(domain, expected);
	return {
		verified: wkOk,
		method: wkOk ? "well-known" : null,
		domain,
		checked: { dns: true, wellKnown: true },
	};
}

/** Instructions payload for the "Verify your domain" UX. */
export function verificationInstructions(ownerId: string, domainInput: string) {
	const domain = normalizeDomain(domainInput);
	const token = expectedVerificationToken(ownerId, domain);
	return {
		domain,
		token,
		methods: {
			dns: {
				type: "TXT" as const,
				host: `${DNS_CHALLENGE_PREFIX}.${domain}`,
				value: token,
				hint: `Add a DNS TXT record at "${DNS_CHALLENGE_PREFIX}.${domain}" with the token as its value.`,
			},
			wellKnown: {
				url: `https://${domain}${WELL_KNOWN_PATH}`,
				content: token,
				hint: `Serve a plain-text file at ${WELL_KNOWN_PATH} containing only the token.`,
			},
		},
	};
}
