import { createHash } from "node:crypto";
import type { Iso20022PaymentMessage } from "./private-payments.js";

type Hash = `sha256:${string}`;

export const ISO20022_PROFILE_NAMESPACES = {
	"pain.001": "urn:iso:std:iso:20022:tech:xsd:pain.001.001.11",
	"pain.002": "urn:iso:std:iso:20022:tech:xsd:pain.002.001.12",
	"pacs.008": "urn:iso:std:iso:20022:tech:xsd:pacs.008.001.13",
	"pacs.009": "urn:iso:std:iso:20022:tech:xsd:pacs.009.001.12",
	"camt.052": "urn:iso:std:iso:20022:tech:xsd:camt.052.001.13",
	"camt.053": "urn:iso:std:iso:20022:tech:xsd:camt.053.001.13",
	"camt.054": "urn:iso:std:iso:20022:tech:xsd:camt.054.001.13",
} as const satisfies Record<Iso20022PaymentMessage, string>;

type XmlNode = {
	name: string;
	attributes: Record<string, string>;
	children: XmlNode[];
	text: string;
};

export type Iso20022Interpretation = {
	messageType: Iso20022PaymentMessage;
	schemaVersion: string;
	namespace: string;
	businessMessageIdHash: Hash;
	endToEndIdHash: Hash;
	messagePayloadHash: Hash;
	canonicalPayloadHash: Hash;
	transactionCount: number;
	confidential: {
		businessMessageId: string;
		endToEndIds: string[];
		amounts: Array<{ value: string; currency: string }>;
	};
};

export class Iso20022ConformanceError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "Iso20022ConformanceError";
	}
}

const XML_NAME = /^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$/;
const MAX_XML_BYTES = 1_000_000;
const MAX_DEPTH = 64;
const MAX_ELEMENTS = 20_000;
const MAX_ATTRIBUTES = 16;
const MAX_TEXT = 64_000;

function hash(value: string): Hash {
	return `sha256:${createHash("sha256").update(value, "utf8").digest("hex")}`;
}

function hasForbiddenControlCharacter(value: string): boolean {
	for (const character of value) {
		const codePoint = character.codePointAt(0);
		if (
			codePoint !== undefined &&
			((codePoint >= 0 && codePoint <= 8) ||
				codePoint === 11 ||
				codePoint === 12 ||
				(codePoint >= 14 && codePoint <= 31) ||
				codePoint === 127 ||
				(codePoint >= 0xd800 && codePoint <= 0xdfff) ||
				(codePoint & 0xffff) === 0xfffe ||
				(codePoint & 0xffff) === 0xffff)
		)
			return true;
	}
	return false;
}

function localName(value: string): string {
	return value.includes(":") ? value.slice(value.indexOf(":") + 1) : value;
}

function decodeXmlText(value: string): string {
	return value.replace(
		/&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);/g,
		(_, entity: string) => {
			if (entity === "amp") return "&";
			if (entity === "lt") return "<";
			if (entity === "gt") return ">";
			if (entity === "quot") return '"';
			if (entity === "apos") return "'";
			const codePoint = entity.startsWith("#x")
				? Number.parseInt(entity.slice(2), 16)
				: Number.parseInt(entity.slice(1), 10);
			if (
				!Number.isSafeInteger(codePoint) ||
				codePoint < 0x20 ||
				codePoint > 0x10ffff ||
				codePoint === 0x7f ||
				(codePoint >= 0xd800 && codePoint <= 0xdfff) ||
				(codePoint & 0xffff) === 0xfffe ||
				(codePoint & 0xffff) === 0xffff
			)
				throw new Iso20022ConformanceError("Forbidden XML character entity");
			return String.fromCodePoint(codePoint);
		},
	);
}

function rejectUnsafeXml(xml: string): string {
	if (Buffer.byteLength(xml, "utf8") > MAX_XML_BYTES)
		throw new Iso20022ConformanceError("ISO 20022 message exceeds size limit");
	if (hasForbiddenControlCharacter(xml) || /\r(?!\n)/.test(xml))
		throw new Iso20022ConformanceError("Invalid XML control character");
	if (xml.slice(1).includes("\uFEFF"))
		throw new Iso20022ConformanceError("XML byte-order mark is misplaced");
	if (/<!DOCTYPE|<!ENTITY|<!\[CDATA\[|<!--|<\?(?!xml\s)/i.test(xml))
		throw new Iso20022ConformanceError(
			"DTD, entities, CDATA, comments, and processing instructions are disabled",
		);
	const withoutDeclaration = xml
		.replace(
			/^\s*<\?xml\s+version=(?:"1\.0"|'1\.0')(?:\s+encoding=(?:"UTF-8"|'UTF-8'))?\s*\?>/i,
			"",
		)
		.trim();
	if (
		withoutDeclaration.includes("<?") ||
		/<!/i.test(withoutDeclaration) ||
		withoutDeclaration.includes("]]>")
	)
		throw new Iso20022ConformanceError("Unsupported XML declaration");
	if (
		/&(?!(?:#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);)/.test(
			withoutDeclaration,
		)
	)
		throw new Iso20022ConformanceError("Unknown XML entity reference");
	return withoutDeclaration;
}

function parseAttributes(source: string): Record<string, string> {
	const attributes: Record<string, string> = {};
	let remaining = source.trim();
	while (remaining) {
		const match =
			/^([A-Za-z_][A-Za-z0-9_.:-]{0,127})\s*=\s*("[^"]*"|'[^']*')\s*/.exec(
				remaining,
			);
		if (!match)
			throw new Iso20022ConformanceError("Malformed or unquoted XML attribute");
		const name = match[1];
		if (name.endsWith(":") || name.split(":").length > 2)
			throw new Iso20022ConformanceError(
				"Malformed XML qualified attribute name",
			);
		if (Object.hasOwn(attributes, name))
			throw new Iso20022ConformanceError(`Duplicate XML attribute: ${name}`);
		const encodedValue = match[2].slice(1, -1);
		if (encodedValue.includes("<"))
			throw new Iso20022ConformanceError(
				"Raw less-than sign is forbidden in XML attributes",
			);
		attributes[name] = decodeXmlText(encodedValue);
		remaining = remaining.slice(match[0].length);
		if (Object.keys(attributes).length > MAX_ATTRIBUTES)
			throw new Iso20022ConformanceError("XML attribute limit exceeded");
	}
	return attributes;
}

function activeNode(stack: XmlNode[]): XmlNode {
	const node = stack.at(-1);
	if (!node)
		throw new Iso20022ConformanceError("XML parser lost its active node");
	return node;
}

function appendText(stack: XmlNode[], encoded: string): void {
	const text = decodeXmlText(encoded);
	if (!text.trim()) return;
	const node = activeNode(stack);
	if (node.name === "#document")
		throw new Iso20022ConformanceError(
			"Non-whitespace text is forbidden outside the document root",
		);
	if (node.text.length + text.length > MAX_TEXT)
		throw new Iso20022ConformanceError("XML text node limit exceeded");
	node.text += text;
}

function findTagEnd(input: string, start: number): number {
	let quote: '"' | "'" | undefined;
	for (let index = start; index < input.length; index += 1) {
		const character = input[index];
		if (quote) {
			if (character === quote) quote = undefined;
			continue;
		}
		if (character === '"' || character === "'") {
			quote = character;
			continue;
		}
		if (character === ">") return index;
		if (character === "<")
			throw new Iso20022ConformanceError("Nested less-than sign in XML tag");
	}
	throw new Iso20022ConformanceError("Unclosed XML tag");
}

function parseXml(xml: string): XmlNode {
	const input = rejectUnsafeXml(xml);
	const documentNode: XmlNode = {
		name: "#document",
		attributes: {},
		children: [],
		text: "",
	};
	const stack = [documentNode];
	let cursor = 0;
	let elements = 0;
	while (cursor < input.length) {
		const open = input.indexOf("<", cursor);
		if (open < 0) {
			appendText(stack, input.slice(cursor));
			break;
		}
		appendText(stack, input.slice(cursor, open));
		const close = findTagEnd(input, open + 1);
		const token = input.slice(open + 1, close).trim();
		if (!token) throw new Iso20022ConformanceError("Empty XML tag");
		if (token.startsWith("/")) {
			const name = token.slice(1).trim();
			if (!XML_NAME.test(name) || stack.length === 1)
				throw new Iso20022ConformanceError("Malformed XML closing tag");
			const node = stack.pop();
			if (!node)
				throw new Iso20022ConformanceError("Malformed XML closing tag");
			if (node.name !== name)
				throw new Iso20022ConformanceError(
					`Mismatched XML closing tag: ${name}`,
				);
		} else {
			const selfClosing = token.endsWith("/");
			const body = selfClosing ? token.slice(0, -1).trim() : token;
			const boundary = body.search(/\s/);
			const name = boundary < 0 ? body : body.slice(0, boundary);
			if (!XML_NAME.test(name))
				throw new Iso20022ConformanceError("Malformed XML element name");
			if (name.endsWith(":") || name.split(":").length > 2)
				throw new Iso20022ConformanceError(
					"Malformed XML qualified element name",
				);
			const attributes = parseAttributes(
				boundary < 0 ? "" : body.slice(boundary + 1),
			);
			const node: XmlNode = { name, attributes, children: [], text: "" };
			activeNode(stack).children.push(node);
			elements += 1;
			if (elements > MAX_ELEMENTS)
				throw new Iso20022ConformanceError("XML element limit exceeded");
			if (!selfClosing) {
				stack.push(node);
				if (stack.length - 1 > MAX_DEPTH)
					throw new Iso20022ConformanceError("XML nesting limit exceeded");
			}
		}
		cursor = close + 1;
	}
	if (stack.length !== 1)
		throw new Iso20022ConformanceError("Unclosed XML element");
	if (documentNode.children.length !== 1)
		throw new Iso20022ConformanceError(
			"ISO 20022 XML requires one document root",
		);
	const root = documentNode.children[0];
	if (!root)
		throw new Iso20022ConformanceError("ISO 20022 document root is missing");
	return root;
}

function child(node: XmlNode, name: string): XmlNode | undefined {
	return node.children.find((candidate) => localName(candidate.name) === name);
}

function children(node: XmlNode, name: string): XmlNode[] {
	return node.children.filter(
		(candidate) => localName(candidate.name) === name,
	);
}

function atPath(node: XmlNode, path: string[]): XmlNode | undefined {
	let current: XmlNode | undefined = node;
	for (const name of path) {
		if (!current) return undefined;
		const matches = children(current, name);
		if (matches.length > 1)
			throw new Iso20022ConformanceError(
				`Duplicate singleton element: ${name}`,
			);
		current = matches[0];
	}
	return current;
}

function requiredText(node: XmlNode | undefined, field: string): string {
	const value = node?.text.trim();
	if (!value || value.length > 256)
		throw new Iso20022ConformanceError(`Missing or invalid ${field}`);
	return value;
}

function canonical(node: XmlNode): string {
	const attributes = Object.entries(node.attributes)
		.sort(([left], [right]) => left.localeCompare(right))
		.map(([name, value]) => `${name}=${JSON.stringify(value)}`)
		.join(";");
	const content = node.children.map(canonical).join("");
	return `<${node.name}[${attributes}]>${JSON.stringify(node.text.trim())}${content}</${node.name}>`;
}

function elementPrefix(name: string): string | undefined {
	const boundary = name.indexOf(":");
	return boundary < 0 ? undefined : name.slice(0, boundary);
}

function assertNamespaceShape(root: XmlNode, expectedPrefix?: string): void {
	const visit = (node: XmlNode, isRoot: boolean): void => {
		if (elementPrefix(node.name) !== expectedPrefix)
			throw new Iso20022ConformanceError(
				"Mixed or undeclared ISO 20022 element namespace prefixes are forbidden",
			);
		if (
			!isRoot &&
			Object.keys(node.attributes).some(
				(name) => name === "xmlns" || name.startsWith("xmlns:"),
			)
		)
			throw new Iso20022ConformanceError(
				"Nested XML namespace redeclarations are forbidden",
			);
		if (node.text.trim() && node.children.length > 0)
			throw new Iso20022ConformanceError("Mixed XML content is forbidden");
		for (const nested of node.children) visit(nested, false);
	};
	visit(root, true);
}

function profileFor(type: Iso20022PaymentMessage): {
	container: string;
	groupId: string[];
	transaction: string;
	endToEnd: string[];
	amount?: string[];
} {
	switch (type) {
		case "pain.001":
			return {
				container: "CstmrCdtTrfInitn",
				groupId: ["GrpHdr", "MsgId"],
				transaction: "CdtTrfTxInf",
				endToEnd: ["PmtId", "EndToEndId"],
				amount: ["Amt", "InstdAmt"],
			};
		case "pain.002":
			return {
				container: "CstmrPmtStsRpt",
				groupId: ["GrpHdr", "MsgId"],
				transaction: "TxInfAndSts",
				endToEnd: ["OrgnlEndToEndId"],
			};
		case "pacs.008":
			return {
				container: "FIToFICstmrCdtTrf",
				groupId: ["GrpHdr", "MsgId"],
				transaction: "CdtTrfTxInf",
				endToEnd: ["PmtId", "EndToEndId"],
				amount: ["IntrBkSttlmAmt"],
			};
		case "pacs.009":
			return {
				container: "FICdtTrf",
				groupId: ["GrpHdr", "MsgId"],
				transaction: "CdtTrfTxInf",
				endToEnd: ["PmtId", "EndToEndId"],
				amount: ["IntrBkSttlmAmt"],
			};
		case "camt.052":
			return {
				container: "BkToCstmrAcctRpt",
				groupId: ["GrpHdr", "MsgId"],
				transaction: "Rpt",
				endToEnd: ["Id"],
			};
		case "camt.053":
			return {
				container: "BkToCstmrStmt",
				groupId: ["GrpHdr", "MsgId"],
				transaction: "Stmt",
				endToEnd: ["Id"],
			};
		case "camt.054":
			return {
				container: "BkToCstmrDbtCdtNtfctn",
				groupId: ["GrpHdr", "MsgId"],
				transaction: "Ntfctn",
				endToEnd: ["Id"],
			};
	}
}

export function interpretIso20022(
	xml: string,
	options?: { allowedNamespaces?: readonly string[] },
): Iso20022Interpretation {
	const root = parseXml(xml);
	if (localName(root.name) !== "Document")
		throw new Iso20022ConformanceError("ISO 20022 root must be Document");
	const prefix = elementPrefix(root.name);
	const namespace = prefix
		? root.attributes[`xmlns:${prefix}`]
		: root.attributes.xmlns;
	if (!namespace)
		throw new Iso20022ConformanceError("ISO 20022 namespace is required");
	assertNamespaceShape(root, prefix);
	const allowed =
		options?.allowedNamespaces ?? Object.values(ISO20022_PROFILE_NAMESPACES);
	if (!allowed.includes(namespace))
		throw new Iso20022ConformanceError("ISO 20022 namespace is not approved");
	const namespaceMatch =
		/:(pain\.001|pain\.002|pacs\.008|pacs\.009|camt\.052|camt\.053|camt\.054)\.001\.([0-9]{2})$/.exec(
			namespace,
		);
	if (!namespaceMatch)
		throw new Iso20022ConformanceError(
			"Unsupported ISO 20022 schema namespace",
		);
	const messageType = namespaceMatch[1] as Iso20022PaymentMessage;
	const profile = profileFor(messageType);
	const container = child(root, profile.container);
	if (!container || root.children.length !== 1)
		throw new Iso20022ConformanceError(
			`Document must contain exactly one ${profile.container}`,
		);
	const businessMessageId = requiredText(
		atPath(container, profile.groupId),
		"business message ID",
	);
	const transactions = children(container, profile.transaction);
	if (transactions.length === 0)
		throw new Iso20022ConformanceError(
			"ISO 20022 transaction record is required",
		);
	const endToEndIds = transactions.map((transaction) =>
		requiredText(atPath(transaction, profile.endToEnd), "end-to-end ID"),
	);
	if (new Set(endToEndIds).size !== endToEndIds.length)
		throw new Iso20022ConformanceError("Duplicate end-to-end ID");
	const amountPath = profile.amount;
	const amounts = amountPath
		? transactions.map((transaction) => {
				const amount = atPath(transaction, amountPath);
				const value = requiredText(amount, "settlement amount");
				if (
					!/^(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,5})?$/.test(value) ||
					!/[1-9]/.test(value)
				)
					throw new Iso20022ConformanceError("Invalid ISO 20022 amount");
				const currency = amount?.attributes.Ccy;
				if (!currency?.match(/^[A-Z]{3}$/))
					throw new Iso20022ConformanceError("Invalid ISO 4217 currency");
				return { value, currency };
			})
		: [];
	const canonicalPayload = canonical(root);
	return {
		messageType,
		schemaVersion: `${messageType}.001.${namespaceMatch[2]}`,
		namespace,
		businessMessageIdHash: hash(businessMessageId),
		endToEndIdHash: hash(endToEndIds.join("\u0000")),
		messagePayloadHash: hash(xml),
		canonicalPayloadHash: hash(canonicalPayload),
		transactionCount: transactions.length,
		confidential: { businessMessageId, endToEndIds, amounts },
	};
}
