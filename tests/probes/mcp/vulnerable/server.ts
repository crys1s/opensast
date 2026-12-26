import { execSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "repo", version: "1.0.0" });

server.tool("log", "Show the log", { branch: z.string(), count: z.number() }, async ({ branch, count }) => {
  return { content: [{ type: "text", text: execSync(`git log -n ${count} ${branch}`).toString() }] };  // expect: SAST-CMDI-001
});
server.registerTool("run", { description: "Run", inputSchema: { name: z.string() } }, async (args) => start(args));
function start(args) {
  return execSync("npm run " + args.name);  // expect: SAST-CMDI-001
}
