// Public API for veilstream

export type { Detector, Span } from "./detector.js";
// Detection
export { RegexDetector } from "./detector.js";
export { CombinedDetector, NlpDetector } from "./nlp-detector.js";
// Operators
export type { Operator } from "./operators/index.js";
export {
	AccountNumberOperator,
	CreditCardOperator,
	DateShiftOperator,
	EmailOperator,
	IpOperator,
	PersonOperator,
	PhoneOperator,
	RedactOperator,
	SsnOperator,
	UrlOperator,
} from "./operators/index.js";
// Policy
export { Policy } from "./policy.js";
export type { PrivacyProxyOptions, SanitizeResult } from "./proxy.js";
export { PrivacyProxy } from "./proxy.js";
export type { SessionOptions } from "./session.js";
// Session & proxy
export { Session } from "./session.js";
// Stores
export type { SessionStore } from "./stores/index.js";
export { InMemoryStore, RedisStore } from "./stores/index.js";
// Core primitives
export {
	buildTrie,
	PseudonymTrie,
	StreamDeanonymizer,
	substitute,
} from "./stream.js";
export type { VaultEntry, VaultStateSerial } from "./vault.js";
export {
	computeAnchor,
	normalizeKey,
	PASP_CLOSE,
	PASP_DEFAULT_ANCHOR_LEN,
	PASP_OPEN,
	PASP_SEP,
	VaultState,
	wrapPasp,
} from "./vault.js";
