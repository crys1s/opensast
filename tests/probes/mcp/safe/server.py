import subprocess
import sqlite3
from typing import Literal
from mcp.server.fastmcp import Context, FastMCP
mcp = FastMCP("repo")


@mcp.tool()
def log(branch: str, count: int = 5, style: Literal["short", "full"] = "short", ctx: Context = None) -> str:
    subprocess.check_output(f"git log -n {count} --format={style}", shell=True, text=True)
    return subprocess.check_output(["git", "log", "--", branch], text=True)


@mcp.tool()
def read(path: str) -> str:
    db = sqlite3.connect("repo.db")
    db.execute("SELECT * FROM files WHERE name = ?", (path,))
    with open(path) as f:
        return f.read()
