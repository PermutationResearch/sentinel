import {
	closeSync,
	existsSync,
	mkdirSync,
	openSync,
	readFileSync,
	renameSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { logger } from "./logger.js";

/** Resolved lazily so tests and multi-tenant paths can set DATA_DIR before first DB access. */
function dataDirRoot(): string {
	return resolve(process.env.DATA_DIR ?? "./data");
}

export function assertSafeDbPath(file: string): void {
	const root = dataDirRoot();
	const abs = resolve(file);
	if (!abs.startsWith(`${root}/`) && abs !== root) {
		throw new Error(`DB file path escapes data directory: ${abs}`);
	}
}

// Default: 5ms × 40 = 200ms max block. Tunable via env for high-write deployments.
// Keep well below 3s to avoid stalling the Node.js event loop under burst writes.
const LOCK_WAIT_MS = Number(process.env.FILE_STORE_LOCK_WAIT_MS ?? 5);
const LOCK_RETRIES = Number(process.env.FILE_STORE_LOCK_RETRIES ?? 40);

/** When false (default in production), corrupt JSON throws instead of returning fallback. */
function fileStoreLenientJson(): boolean {
	return (
		process.env.DEV_MODE === "true" ||
		process.env.FILE_STORE_LENIENT_JSON === "true"
	);
}

function sleepMs(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

export function readJsonFile<T>(file: string, fallback: T): T {
	if (!existsSync(file)) return fallback;
	try {
		return JSON.parse(readFileSync(file, "utf8")) as T;
	} catch (e) {
		const msg = e instanceof Error ? e.message : String(e);
		if (fileStoreLenientJson()) {
			logger.warn({ err: msg, file }, "JSON parse failed, using fallback");
			return fallback;
		}
		logger.error({ err: msg, file }, "JSON parse failed");
		throw new Error(`Invalid or corrupt JSON file: ${file}`);
	}
}

export function writeJsonFileAtomic(file: string, data: unknown) {
	mkdirSync(dirname(file), { recursive: true });
	const tmp = `${file}.tmp`;
	writeFileSync(tmp, JSON.stringify(data, null, 2));
	renameSync(tmp, file);
}

export async function withFileLock<T>(
	lockName: string,
	fn: () => T,
): Promise<T> {
	const lockFile = `${lockName}.lock`;
	mkdirSync(dirname(lockFile), { recursive: true });

	let acquired = false;
	let fd: number | null = null;
	for (let i = 0; i < LOCK_RETRIES; i++) {
		try {
			// O_CREAT | O_EXCL: atomic on POSIX — fails if file exists
			fd = openSync(lockFile, "wx");
			closeSync(fd);
			fd = null;
			acquired = true;
			break;
		} catch {
			await sleepMs(LOCK_WAIT_MS);
		}
	}
	if (!acquired) throw new Error(`Could not acquire file lock: ${lockFile}`);

	try {
		return fn();
	} finally {
		rmSync(lockFile, { force: true });
	}
}

export function fileMtimeMs(file: string): number {
	try {
		return statSync(file).mtimeMs;
	} catch {
		return 0;
	}
}

/**
 * Run `fn` (which is expected to call `persist()`) and swallow errors.
 *
 * Use this in write operations where a transient file-lock failure must not
 * crash the caller — the next successful write will include the current data.
 *
 * @param fn    The persist function to call.
 * @param label Short description used in the warning log line.
 */
export function tryPersist(fn: () => Promise<void>, label: string): void {
	fn().catch((e) => {
		const msg = e instanceof Error ? e.message : String(e);
		logger.warn({ err: msg, label }, "Persist skipped");
	});
}
