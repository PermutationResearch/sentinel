import { readFile, writeFile } from "node:fs/promises";

type ReviewStatus = "pending" | "false-positive" | "valid-block" | string;

interface DecisionReview {
	reviewId?: string;
	clientId?: string;
	requestId?: string;
	decision?: string;
	status: ReviewStatus;
	routePath?: string;
	route?: string;
	reviewer?: string;
	createdAt?: string;
	reviewedAt?: string;
}

interface FalsePositiveReviewReport {
	total: number;
	reviewed: number;
	pending: number;
	falsePositive: number;
	validBlock: number;
	falsePositiveRate: number;
	reviewCoverage: number;
	byRoute: Record<
		string,
		{
			total: number;
			reviewed: number;
			falsePositive: number;
			validBlock: number;
			falsePositiveRate: number;
		}
	>;
}

async function main() {
	const args = parseArgs(process.argv.slice(2));
	const file = args.file ?? "data/false-positive-reviews.json";
	const output = args.output;
	const minReviewed = numberArg(args.minReviewed, 0);
	const maxFalsePositiveRate = numberArg(args.maxFalsePositiveRate, 1);
	const report = summarize(await loadReviews(file));

	console.log(JSON.stringify(report, null, 2));
	if (output) {
		await writeFile(output, `${JSON.stringify(report, null, 2)}\n`, "utf8");
	}

	if (report.reviewed < minReviewed) {
		throw new Error(
			`Reviewed decisions ${report.reviewed} below required ${minReviewed}`,
		);
	}
	if (report.falsePositiveRate > maxFalsePositiveRate) {
		throw new Error(
			`False-positive rate ${report.falsePositiveRate} above required ${maxFalsePositiveRate}`,
		);
	}
}

async function loadReviews(file: string): Promise<DecisionReview[]> {
	try {
		const text = await readFile(file, "utf8");
		if (!text.trim()) return [];
		const payload = JSON.parse(text) as unknown;
		if (!Array.isArray(payload))
			throw new Error(`${file} must contain a JSON array`);
		return payload.filter(isDecisionReview);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
		throw error;
	}
}

function isDecisionReview(value: unknown): value is DecisionReview {
	return Boolean(
		value &&
			typeof value === "object" &&
			"status" in value &&
			typeof (value as { status: unknown }).status === "string",
	);
}

function summarize(reviews: DecisionReview[]): FalsePositiveReviewReport {
	const buckets = new Map<string, DecisionReview[]>();
	for (const review of reviews) {
		const route = review.routePath ?? review.route ?? "unknown";
		const items = buckets.get(route) ?? [];
		items.push(review);
		buckets.set(route, items);
	}
	const reviewed = reviews.filter(isReviewed);
	const falsePositive = reviewed.filter(
		(review) => review.status === "false-positive",
	).length;
	const validBlock = reviewed.filter(
		(review) => review.status === "valid-block",
	).length;
	const byRoute = Object.fromEntries(
		Array.from(buckets.entries())
			.sort(([a], [b]) => a.localeCompare(b))
			.map(([route, routeReviews]) => {
				const routeReviewed = routeReviews.filter(isReviewed);
				const routeFalsePositive = routeReviewed.filter(
					(review) => review.status === "false-positive",
				).length;
				const routeValidBlock = routeReviewed.filter(
					(review) => review.status === "valid-block",
				).length;
				return [
					route,
					{
						total: routeReviews.length,
						reviewed: routeReviewed.length,
						falsePositive: routeFalsePositive,
						validBlock: routeValidBlock,
						falsePositiveRate: rate(routeFalsePositive, routeReviewed.length),
					},
				];
			}),
	);

	return {
		total: reviews.length,
		reviewed: reviewed.length,
		pending: reviews.length - reviewed.length,
		falsePositive,
		validBlock,
		falsePositiveRate: rate(falsePositive, reviewed.length),
		reviewCoverage: rate(reviewed.length, reviews.length),
		byRoute,
	};
}

function isReviewed(review: DecisionReview): boolean {
	return review.status === "false-positive" || review.status === "valid-block";
}

function rate(numerator: number, denominator: number): number {
	return denominator === 0 ? 0 : numerator / denominator;
}

function numberArg(value: string | undefined, fallback: number): number {
	if (value === undefined) return fallback;
	const parsed = Number(value);
	if (!Number.isFinite(parsed)) throw new Error(`Invalid number: ${value}`);
	return parsed;
}

function parseArgs(args: string[]): Record<string, string> {
	const out: Record<string, string> = {};
	for (let i = 0; i < args.length; i++) {
		const arg = args[i];
		if (!arg.startsWith("--")) continue;
		const key = arg.slice(2);
		const next = args[i + 1];
		if (!next || next.startsWith("--")) {
			out[key] = "true";
			continue;
		}
		out[key] = next;
		i += 1;
	}
	return out;
}

void main().catch((error) => {
	console.error(error instanceof Error ? error.message : String(error));
	process.exit(1);
});
