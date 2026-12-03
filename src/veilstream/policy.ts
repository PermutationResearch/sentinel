/**
 * Policy: maps PII label → operator instance.
 *
 * default() — reversible pseudonymization for most labels.
 * strict()  — all labels redacted (irreversible).
 * custom()  — caller-supplied map.
 */

import { DateShiftOperator } from "./operators/date-ops.js";
import {
	AccountNumberOperator,
	CreditCardOperator,
	EmailOperator,
	IpOperator,
	PersonOperator,
	PhoneOperator,
	UrlOperator,
} from "./operators/faker-ops.js";
import type { Operator } from "./operators/redact.js";
import { RedactOperator } from "./operators/redact.js";

export type LabelMap = Map<string, Operator>;

export class Policy {
	private readonly map: LabelMap;

	constructor(map: LabelMap) {
		this.map = map;
	}

	operatorFor(label: string): Operator {
		return this.map.get(label) ?? new RedactOperator(label);
	}

	static default(): Policy {
		const entries: Array<[string, Operator]> = [
			["PERSON", new PersonOperator()],
			["EMAIL", new EmailOperator()],
			["PHONE", new PhoneOperator()],
			["URL", new UrlOperator()],
			["IP_ADDRESS", new IpOperator()],
			["DATE", new DateShiftOperator()],
			["CREDIT_CARD", new CreditCardOperator()],
			["SSN", new RedactOperator("SSN")],
			["SIN", new RedactOperator("SIN")],
			["ACCOUNT_NUMBER", new AccountNumberOperator()],
			["ADDRESS", new RedactOperator("ADDRESS")],
			["POSTAL_CODE", new RedactOperator("POSTAL_CODE")],
			["LOCATION", new RedactOperator("LOCATION")],
			["ORG", new RedactOperator("ORG")],
		];
		return new Policy(new Map(entries));
	}

	static strict(): Policy {
		const labels = [
			"PERSON",
			"EMAIL",
			"PHONE",
			"URL",
			"IP_ADDRESS",
			"DATE",
			"CREDIT_CARD",
			"SSN",
			"SIN",
			"ACCOUNT_NUMBER",
			"ADDRESS",
			"POSTAL_CODE",
		];
		const m: LabelMap = new Map(labels.map((l) => [l, new RedactOperator(l)]));
		return new Policy(m);
	}

	static custom(entries: Record<string, Operator>): Policy {
		return new Policy(new Map(Object.entries(entries)));
	}
}
