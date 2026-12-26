from typing import Annotated
from fastapi import Depends, FastAPI, Query
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
import httpx
app = FastAPI()


def get_db():
    yield Session()


def get_current_user(token: str = Depends(scheme)):
    return db.get(User, decode(token))


@app.get("/users")
def users(q: str, tag: str, db=Depends(get_db), user=Depends(get_current_user)):
    conditions = [User.name.ilike(f"%{q}%")]
    if tag:
        conditions.append(or_(User.tag == tag, User.id.in_([tag])))
    query = select(User).join(Team).where(and_(*conditions)).order_by(User.id)
    if q:
        query = query.where(User.email == q)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    db.execute(update(User).where(User.id == q).values(name=tag))
    db.execute(pg_insert(User).values(name=q).on_conflict_do_nothing())
    return db.execute(query.limit(10)).all(), total


@app.post("/avatar")
def avatar(db=Depends(get_db), user: Annotated[User, Depends(get_current_user)] = None):
    with open(f"avatars/{user.id}.png", "wb") as f:
        f.write(b"")
    return db.execute(f"SELECT {user.id}")


@app.get("/rates")
async def rates(base: str = Query(pattern=r"^[A-Za-z]{3,8}$")):
    async with httpx.AsyncClient() as client:
        return await client.get(f"https://{base}.rates.example/latest")
