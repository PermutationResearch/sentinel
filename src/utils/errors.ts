/**
 * Safely extract an error message from an unknown thrown value.
 * Use in catch blocks instead of `catch (e: any)`.
 */
export function getErrorMessage(e: unknown): string {
	if (e instanceof Error) return e.message;
	return String(e);
}

/**
 * Production-safe error message.
 * In DEV_MODE, returns the real error for debugging.
 * In production, returns the generic fallback and the real error should be logged separately.
 */
export function safeErrorMessage(e: unknown, fallback: string): string {
	if (process.env.DEV_MODE === "true") return getErrorMessage(e);
	return fallback;
}
