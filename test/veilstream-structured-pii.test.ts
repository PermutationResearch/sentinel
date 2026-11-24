import assert from "node:assert/strict";
import test from "node:test";

import { RegexPiiDetector } from "../packages/veilstream-browser/src/index.js";

const detector = new RegexPiiDetector();

function found(text: string): string[] {
	return detector
		.detect(text)
		.map((span) => `${span.label}:${text.slice(span.start, span.end)}`);
}

function assertFinds(text: string, expected: string[]) {
	const spans = found(text);
	for (const item of expected) {
		assert.ok(
			spans.includes(item),
			`expected ${item} in ${JSON.stringify(text)}, got ${JSON.stringify(spans)}`,
		);
	}
}

function assertNoLabel(text: string, label: string) {
	const spans = found(text).filter((span) => span.startsWith(`${label}:`));
	assert.deepEqual(
		spans,
		[],
		`no ${label} expected in ${JSON.stringify(text)}`,
	);
}

test("structured-pii: values announced by a cue word", () => {
	assertFinds("The account number for this loan is Z95632187.", [
		"ACCOUNT_NUMBER:Z95632187",
	]);
	assertFinds("account_number: 9837256132", ["ACCOUNT_NUMBER:9837256132"]);
	assertFinds("| Account Number      | 476298513019 |", [
		"ACCOUNT_NUMBER:476298513019",
	]);
	assertFinds("Social Security Numbers: 340-61-8071, 527 683 015", [
		"SSN:340-61-8071",
		"SSN:527 683 015",
	]);
	assertFinds("SSN of affected individual: 254 776 834.", ["SSN:254 776 834"]);
	assertFinds("Contact: 3696286237, 00466223582, Address: 4 Elm Road", [
		"PHONE:3696286237",
		"PHONE:00466223582",
	]);
	assertFinds("contact our support team at 06 12 34 56 78 or by email", [
		"PHONE:06 12 34 56 78",
	]);
});

test("structured-pii: cue words do not turn amounts, dates or short numbers into identifiers", () => {
	assertNoLabel("Your account balance is 12345.67 today.", "ACCOUNT_NUMBER");
	assertNoLabel("The account was opened on 2023-05-01.", "ACCOUNT_NUMBER");
	assertNoLabel("Please call 911 now.", "PHONE");
	assertNoLabel("This accounts for 2024000 of revenue.", "ACCOUNT_NUMBER");
});

test("structured-pii: phone shapes without a cue", () => {
	assertFinds("Ring +44(0)151 4960594 or +91-98765-43210.", [
		"PHONE:+44(0)151 4960594",
		"PHONE:+91-98765-43210",
	]);
	assertFinds("Office line 01273 335214, mobile (07)-1515-8741.", [
		"PHONE:01273 335214",
		"PHONE:(07)-1515-8741",
	]);
	assertFinds("(781)614-0869x605 or 001-432-359-4793x185", [
		"PHONE:(781)614-0869x605",
		"PHONE:001-432-359-4793x185",
	]);
	assertNoLabel("Released 01.02.2023, build 0755.", "PHONE");
});

test("structured-pii: national identifiers", () => {
	assertFinds("NI number QQ 12 34 56 C and AB123456C.", [
		"SSN:QQ 12 34 56 C",
		"SSN:AB123456C",
	]);
	// Equal spans: the SSN shape wins over the national phone shape.
	assertFinds("Anis, with the ssn of 058-63-2470, hereby agrees.", [
		"SSN:058-63-2470",
	]);
});

test("structured-pii: IPv6 addresses, not times, C++ scopes or MAC addresses", () => {
	assertFinds(
		"Peers 2001:0db8:85a3:0000:0000:8a2e:0370:7334 and 2a02:4d60:1031::85e1:79f2.",
		[
			"IP_ADDRESS:2001:0db8:85a3:0000:0000:8a2e:0370:7334",
			"IP_ADDRESS:2a02:4d60:1031::85e1:79f2",
		],
	);
	assertNoLabel("Meet at 12:30:45 and call std::vector::size.", "IP_ADDRESS");
	assertNoLabel("MAC 00:1A:2B:3C:4D:5E", "IP_ADDRESS");
});

test("structured-pii: IBANs are upper case; key names and tokens are not account numbers", () => {
	assertFinds("Pay NL67 ABNA 1234 5678 90 or GB29NWBK60161331926819.", [
		"ACCOUNT_NUMBER:NL67 ABNA 1234 5678 90",
		"ACCOUNT_NUMBER:GB29NWBK60161331926819",
	]);
	assertNoLabel(
		"Sign with Ed25519; token Nz66EMg5IRPWIsWGT8bX9; ASN AS16509.",
		"ACCOUNT_NUMBER",
	);
});

test("structured-pii: street addresses in common formats", () => {
	assertFinds("Ship to 342 Renee Passage, 34199, Savannahfurt, TN today.", [
		"ADDRESS:342 Renee Passage, 34199, Savannahfurt, TN",
	]);
	assertFinds("She lives at 598 Old Morgantown Rd W.", [
		"ADDRESS:598 Old Morgantown Rd W",
	]);
	assertFinds("Insured: Flat 90 86 Norris River", [
		"ADDRESS:Flat 90 86 Norris River",
	]);
	assertFinds("Inspection at King Fahd Road, Bldg 27.", [
		"ADDRESS:King Fahd Road, Bldg 27",
	]);
	assertFinds("Address: H.No. 32 Kuruvilla Nagar, Bhimavaram, Telangana", [
		"ADDRESS:H.No. 32 Kuruvilla Nagar, Bhimavaram, Telangana",
	]);
	assertFinds("Paris office: 22, Boulevard Haussmann", [
		"ADDRESS:22, Boulevard Haussmann",
	]);
	assertFinds("Ulitsa Tverskaya, 15 and Rua da República 45", [
		"ADDRESS:Ulitsa Tverskaya, 15",
		"ADDRESS:Rua da República 45",
	]);
	assertFinds("Postal: 2 Quinn trail, Apt. 8", [
		"ADDRESS:2 Quinn trail, Apt. 8",
	]);
	assertFinds("Deliver to Dillon Pathway, North Cindychester.", [
		"ADDRESS:Dillon Pathway, North Cindychester",
	]);
});

test("structured-pii: an address does not start on the previous line's phone number", () => {
	assertFinds("1-627-663-4648\n5468 Denise Inlet Apt. 892", [
		"PHONE:1-627-663-4648",
		"ADDRESS:5468 Denise Inlet Apt. 892",
	]);
});

test("structured-pii: headings, years and place names are not addresses", () => {
	assertNoLabel("### 3.3 Rollout Path", "ADDRESS");
	assertNoLabel(
		"In 2020, Wall Street rallied. Our 3 Step Approach works.",
		"ADDRESS",
	);
	assertNoLabel("the 1906 Florida Keys hurricane", "ADDRESS");
	assertNoLabel(
		"paused at Constitution Avenue, 21 Air Force planes",
		"ADDRESS",
	);
});

test("structured-pii: long runs without an @ stay fast", () => {
	const started = performance.now();
	detector.detect(`blob ${"A".repeat(100_000)} end`);
	const elapsed = performance.now() - started;
	assert.ok(
		elapsed < 1500,
		`100k-character token took ${elapsed.toFixed(0)} ms`,
	);
});
