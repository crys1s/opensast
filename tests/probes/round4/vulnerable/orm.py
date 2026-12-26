from fastapi import Depends, FastAPI, Query
from sqlalchemy import select, text
import httpx
app = FastAPI()


def get_db():
    yield Session()


def common(name: str = "", limit: int = 10):
    return {"name": name, "limit": limit}


class Paging:
    def __init__(self, name: str = ""):
        self.name = name


@app.get("/users")
def users(q: str, db=Depends(get_db)):
    query = select(User).where(text(f"name = '{q}'"))                # expect: SAST-SQLI-001
    db.execute(query)
    return db.execute("SELECT * FROM users WHERE name = '" + q + "'")            # expect: SAST-SQLI-001


@app.get("/files")
def files(params=Depends(common)):
    return open("data/" + params["name"]).read()                     # expect: SAST-PATH-001


@app.get("/pages")
def pages(p: Paging = Depends()):
    return open("data/" + p.name).read()                             # expect: SAST-PATH-001


@app.get("/rates")
async def rates(base: str = Query(pattern=r"^[A-Za-z]{3,8}")):
    async with httpx.AsyncClient() as client:
        return await client.get(f"https://{base}/latest")            # expect: SAST-SSRF-001
