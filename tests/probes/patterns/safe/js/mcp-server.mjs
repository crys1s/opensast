import fs from "node:fs";
import path from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "notes", version: "1.0.0" }, { capabilities: { tools: {} } });
const TOKEN = "https://oauth2.example.com/token";
const tokenUrl = process.env.OAUTH_TOKEN_URL || "https://oauth2.example.com/token";

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args = {} } = request.params;
  if (name === "read_note") return { content: [{ type: "text", text: fs.readFileSync(args.file, "utf8") }] };
  const res = await fetch(args.url);
  return { content: [{ type: "text", text: await res.text() }] };
});

for (const file of fs.readdirSync("notes", { withFileTypes: true })) fs.statSync(path.join("notes", file.name));
