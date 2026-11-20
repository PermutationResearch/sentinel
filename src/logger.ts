/**
 * Structured logger — single pino instance for the entire application.
 *
 * Replaces raw console.log/warn/error with structured JSON output in production
 * and human-readable pretty output in DEV_MODE.
 *
 * Usage:
 *   import { logger } from "./logger.js";
 *   logger.info({ agentId, score }, "Reputation resolved");
 *   logger.warn({ err }, "Inspector unreachable — falling back to heuristic");
 *   logger.error({ err, sessionId }, "Webhook delivery failed");
 *
 * Child loggers for subsystems:
 *   const log = logger.child({ module: "billing" });
 *   log.info("Checkout session created");
 */

import pino from "pino";

const DEV_MODE = process.env.DEV_MODE === "true";

export const logger = pino({
	level: process.env.LOG_LEVEL ?? (DEV_MODE ? "debug" : "info"),
	...(DEV_MODE
		? {
				transport: {
					target: "pino/file",
					options: { destination: 1 }, // stdout
				},
				formatters: {
					level(label: string) {
						return { level: label };
					},
				},
			}
		: {
				formatters: {
					level(label: string) {
						return { level: label };
					},
				},
			}),
});
