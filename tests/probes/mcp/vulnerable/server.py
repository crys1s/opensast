import subprocess
import sqlite3
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("repo")


@mcp.tool()
def log(branch: str, count: int = 5) -> str:
    return subprocess.check_output(f"git log -n {count} {branch}", shell=True, text=True)  # expect: SAST-CMDI-001


@mcp.tool(name="find")
async def find(name: str) -> list:
    db = sqlite3.connect("repo.db")
    return db.execute("SELECT * FROM files WHERE name = '" + name + "'").fetchall()        # expect: SAST-SQLI-001
