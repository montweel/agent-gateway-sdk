// An MCP server that keeps running when its stdin closes. Writes its pid to the file given as argument.
import fs from "node:fs";

fs.writeFileSync(process.argv[2], String(process.pid));
process.stdin.resume();
setInterval(() => undefined, 1000);
