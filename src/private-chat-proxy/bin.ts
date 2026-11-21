/** Entry point of the `private-chat` npm package (built by scripts/build-private-chat-package.ts). */
import { main } from "./cli.js";

const code = await main(process.argv.slice(2), process.env);
if (code !== null) process.exitCode = code;
