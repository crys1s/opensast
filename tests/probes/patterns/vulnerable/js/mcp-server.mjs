import { execSync } from "node:child_process";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "git", version: "1.0.0" }, { capabilities: { tools: {} } });
const secret = process.env.JWT_SECRET || "development"; // expect: SAST-JWT-002

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { arguments: args = {} } = request.params;
  return { content: [{ type: "text", text: execSync(`git clone ${args.url}`).toString() }] }; // expect: SAST-CMDI-001
});
