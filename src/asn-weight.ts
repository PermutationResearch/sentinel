/**
 * IP-specificity weight for cluster-penalty scaling.
 *
 * Reference: arXiv:2512.19061 (25M-account fraud dataset) — IP is a soft link
 * requiring probability weighting, not a binary gate.  Treating a VPN exit node
 * the same as a residential /32 produces massive false-positive clusters; treating
 * datacenter proxies the same as residential IPs misses professional fraud rings.
 *
 * Weight semantics
 * ────────────────
 *  1.0  residential /32  — high-confidence shared identity signal
 *  0.05 known datacenter / hosting / VPN ASN — almost certainly rotated
 *  0.0  private / loopback — never propagate (test/internal traffic)
 *  0.4  unknown / unresolvable — conservative default
 *
 * The weight gates penalty magnitude in applyIpClusterPenalty:
 *   scaledPenalty = Math.round(BASE_PENALTY * weight)
 * so a residential IP carries the full −25 while a VPN exit carries −1.
 *
 * ASN lookup
 * ──────────
 * Attempts ipinfo.io (free tier, 50 k/month) when IPINFO_TOKEN is set, with a
 * 30-minute Redis cache.  Falls back to a static CIDR-prefix heuristic covering
 * major cloud and VPN providers without any external call.
 */

import { redisGet, redisSet } from "./redis-cache.js";

const WEIGHT_CACHE_TTL_MS = 30 * 60 * 1000; // 30 min
const IPINFO_TIMEOUT_MS = 800;

// ── Known-datacenter / VPN ASN numbers ────────────────────────────────────────
// Source: published AS lists for AWS (16509/14618), GCP (15169), Azure (8075),
// Cloudflare (13335), DigitalOcean (14061), Linode/Akamai (63949),
// Vultr (20473), OVH (16276), Hetzner (24940), plus top commercial VPN ASNs.
const DATACENTER_ASNS = new Set([
	16509,
	14618, // Amazon AWS
	15169, // Google Cloud
	8075, // Microsoft Azure
	13335, // Cloudflare
	14061, // DigitalOcean
	63949, // Linode / Akamai
	20473, // Vultr
	16276, // OVH
	24940, // Hetzner
	6939, // Hurricane Electric
	46606, // Unified Layer
	36352, // ColoCrossing
	8100, // QuadraNet
	40676, // Psychz Networks
	396982, // Google LLC (GCP extra)
	// VPN providers
	9009, // M247 Ltd (NordVPN infrastructure)
	197540, // netcup GmbH
	60068, // Datacamp Limited (PIA infra)
	206092, // SECUREBIT AG
	209854, // Stark Industries Solutions
	212238, // Datacamp Limited
	51167, // Contabo GmbH
	34788, // Neue Medien Muennich (All-Inkl)
	20860, // Iomart Hosting
	35661, // Virtual 1 Ltd
]);

// ── Private / special-use address prefixes (weight 0.0) ───────────────────────
const PRIVATE_PREFIXES: string[] = [
	"10.",
	"192.168.",
	"127.",
	"169.254.",
	"172.16.",
	"172.17.",
	"172.18.",
	"172.19.",
	"172.20.",
	"172.21.",
	"172.22.",
	"172.23.",
	"172.24.",
	"172.25.",
	"172.26.",
	"172.27.",
	"172.28.",
	"172.29.",
	"172.30.",
	"172.31.",
	"::1",
	"fc",
	"fd",
];

// ── Rough CIDR-prefix heuristic for top cloud providers ───────────────────────
// Used when IPINFO_TOKEN is absent.  Not exhaustive — covers the ranges most
// commonly seen in professional fraud infrastructure.
const DATACENTER_PREFIXES: string[] = [
	// AWS (major EC2 allocations)
	"3.",
	"18.116.",
	"18.117.",
	"18.118.",
	"18.119.",
	"18.144.",
	"18.163.",
	"18.184.",
	"18.185.",
	"18.196.",
	"52.",
	"54.",
	// GCP
	"34.64.",
	"34.65.",
	"34.66.",
	"34.67.",
	"34.68.",
	"34.69.",
	"34.70.",
	"34.80.",
	"34.90.",
	"34.96.",
	"34.104.",
	"34.116.",
	"35.184.",
	"35.190.",
	"35.196.",
	"35.228.",
	// Azure
	"13.64.",
	"13.65.",
	"13.66.",
	"13.67.",
	"13.68.",
	"13.69.",
	"13.70.",
	"20.0.",
	"20.1.",
	"20.2.",
	"20.3.",
	"20.4.",
	"20.5.",
	"40.64.",
	"40.65.",
	"40.66.",
	"40.67.",
	"40.68.",
	"40.112.",
	"40.120.",
	// Cloudflare (proxy / CDN)
	"104.16.",
	"104.17.",
	"104.18.",
	"104.19.",
	"104.20.",
	"104.21.",
	"162.158.",
	"172.64.",
	"172.65.",
	"172.66.",
	"172.67.",
	"185.208.",
	"188.114.",
	"190.93.",
	// DigitalOcean
	"104.131.",
	"104.236.",
	"104.248.",
	"138.68.",
	"138.197.",
	"139.59.",
	"142.93.",
	"143.110.",
	"143.198.",
	"157.230.",
	"159.65.",
	"159.89.",
	"159.203.",
	"161.35.",
	"165.22.",
	"165.232.",
	"167.71.",
	"167.172.",
	"174.138.",
	"178.128.",
	"188.166.",
	"198.199.",
	"209.97.",
	// Linode / Akamai
	"45.33.",
	"45.56.",
	"45.79.",
	"66.175.",
	"69.164.",
	"72.14.",
	"74.207.",
	"96.126.",
	"104.200.",
	"139.162.",
	"144.76.",
	"173.255.",
	"192.155.",
	// Vultr
	"45.32.",
	"45.63.",
	"45.76.",
	"45.77.",
	"64.137.",
	"66.42.",
	"108.160.",
	"136.244.",
	"149.28.",
	"155.138.",
	"173.199.",
	"207.246.",
	// OVH / OVHcloud
	"51.75.",
	"51.77.",
	"51.79.",
	"51.81.",
	"51.83.",
	"51.89.",
	"54.36.",
	"54.37.",
	"54.38.",
	"54.39.",
	"87.98.",
	"92.222.",
	"149.202.",
	"151.80.",
	"158.69.",
	"164.132.",
	"167.114.",
	"176.31.",
	"188.165.",
	// Hetzner
	"5.9.",
	"23.88.",
	"37.27.",
	"46.4.",
	"49.12.",
	"65.108.",
	"65.21.",
	"78.46.",
	"88.198.",
	"91.107.",
	"94.130.",
	"95.216.",
	"116.202.",
	"128.140.",
	"135.181.",
	"136.243.",
	"138.201.",
	"142.132.",
	"148.251.",
	"157.90.",
	"159.69.",
	"162.55.",
	"168.119.",
	"176.9.",
	"178.63.",
];

function isPrivate(ip: string): boolean {
	return PRIVATE_PREFIXES.some((p) => ip.startsWith(p));
}

function isDatacenterPrefix(ip: string): boolean {
	return DATACENTER_PREFIXES.some((p) => ip.startsWith(p));
}

interface IpInfoResponse {
	org?: string; // "AS16509 Amazon.com, Inc."
}

async function lookupIpInfo(ip: string): Promise<number | null> {
	const token = process.env.IPINFO_TOKEN;
	if (!token) return null;

	try {
		const ac = new AbortController();
		const tid = setTimeout(() => ac.abort(), IPINFO_TIMEOUT_MS);
		const res = await fetch(`https://ipinfo.io/${ip}/json?token=${token}`, {
			signal: ac.signal,
		});
		clearTimeout(tid);
		if (!res.ok) return null;
		const data = (await res.json()) as IpInfoResponse;
		const orgField = data.org ?? "";
		const asnMatch = orgField.match(/^AS(\d+)/);
		if (!asnMatch) return null;
		const asn = parseInt(asnMatch[1], 10);
		return DATACENTER_ASNS.has(asn) ? 0.05 : 0.95;
	} catch {
		return null;
	}
}

/**
 * Returns a weight in [0.0, 1.0] reflecting how specific this IP is as an
 * identity signal.  Results are cached in Redis for 30 minutes.
 */
export async function resolveIpWeight(ip: string): Promise<number> {
	if (!ip || ip === "unknown") return 0.4;
	if (isPrivate(ip)) return 0.0;

	const cacheKey = `asn-weight:${ip}`;
	const cached = await redisGet<number>(cacheKey);
	if (cached !== null) return cached;

	// 1. Try live ASN lookup via ipinfo.io
	const liveWeight = await lookupIpInfo(ip);
	if (liveWeight !== null) {
		await redisSet(cacheKey, liveWeight, WEIGHT_CACHE_TTL_MS).catch(() => {});
		return liveWeight;
	}

	// 2. Fallback: static prefix heuristic
	const weight = isDatacenterPrefix(ip) ? 0.05 : 0.95;
	await redisSet(cacheKey, weight, WEIGHT_CACHE_TTL_MS).catch(() => {});
	return weight;
}
