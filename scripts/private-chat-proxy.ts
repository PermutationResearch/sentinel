/**
 * Runs `private-chat proxy` from this repository (npm run private-chat:proxy).
 * The command lives in src/private-chat-proxy/cli.ts; the npm package runs the same code.
 */
import { main } from "../src/private-chat-proxy/cli.js";

const code = await main(["proxy"], process.env);
if (code !== null) process.exitCode = code;
