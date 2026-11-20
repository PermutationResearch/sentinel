/**
 * RedactOperator: replace every detected span with a static placeholder.
 * Irreversible — never stored in pseudoToReal.
 */

import type { Span } from "../detector.js";
import type { VaultState } from "../vault.js";

export interface Operator {
	label: string;
	/** Returns the pseudonym to use; also responsible for calling vault.remember(). */
	apply(span: Span, vault: VaultState): string;
}

export class RedactOperator implements Operator {
	readonly label: string;
	private readonly placeholder: string;

	constructor(label: string, placeholder?: string) {
		this.label = label;
		this.placeholder = placeholder ?? `[${label}]`;
	}

	apply(span: Span, vault: VaultState): string {
		vault.remember(this.label, span.text, this.placeholder, false);
		return this.placeholder;
	}
}
