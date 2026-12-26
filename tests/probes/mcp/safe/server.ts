import { execFileSync, execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "repo", version: "1.0.0" });

server.tool("log", "Show the log", { branch: z.string(), count: z.number(), format: z.enum(["short", "full"]) },
  async ({ branch, count, format }) => {
    execSync(`git log -n ${count} --format=${format}`);
    return { content: [{ type: "text", text: execFileSync("git", ["log", "--", branch]).toString() }] };
  });
server.registerTool("read", { description: "Read a file", inputSchema: { path: z.string() } }, async ({ path }) => {
  return { content: [{ type: "text", text: readFileSync(path, "utf8") }] };
});
