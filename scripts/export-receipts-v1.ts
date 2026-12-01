// Print a tenant's receipt.v1 chain as JSON lines, for HSM-II's
// scripts/receipt-verify.mjs. Usage: npm run receipts:export -- <tenant-id>
import { getPgPool } from "../src/pg-storage.js";
import { canonicalJson } from "../src/receipt-v1.js";
import { listReceiptChain } from "../src/trust-receipts.js";

const tenantId = process.argv[2]?.trim();
if (!tenantId) throw new Error("usage: receipts:export <tenant-id>");
try {
	for (const receipt of await listReceiptChain(tenantId))
		process.stdout.write(`${canonicalJson(receipt)}\n`);
} finally {
	await (await getPgPool())?.end();
}
