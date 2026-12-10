// Fails when src/api/schema.d.ts is not what openapi-typescript makes of
// contracts/api/openapi.yaml (the dashboard's types come from the API
// contract). Fix with `npm run gen:api`.
import {execFileSync} from "node:child_process";
import {readFileSync} from "node:fs";
import {join} from "node:path";
import {fileURLToPath} from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
// Relative input path: openapi-typescript turns an absolute Windows path
// with non-ASCII characters into a URL it then cannot open. Without -o it
// writes to stdout.
const want = execFileSync(process.execPath, [
  join("node_modules", "openapi-typescript", "bin", "cli.js"),
  "../../contracts/api/openapi.yaml",
], {cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"]}).replace(/\r\n/g, "\n");
const have = readFileSync(join(root, "src", "api", "schema.d.ts"), "utf8").replace(/\r\n/g, "\n");
if (want.trimEnd() !== have.trimEnd()) {
  console.error("src/api/schema.d.ts is out of date with contracts/api/openapi.yaml: run npm run gen:api");
  process.exit(1);
}
console.log("api types: up to date");
