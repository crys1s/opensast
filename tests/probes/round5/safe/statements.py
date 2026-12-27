from fastapi import FastAPI
from sqlalchemy import select
app = FastAPI()


def _narrow(query, wanted):
    return query.where(Order.name == wanted)


@app.get("/orders")
async def orders(wanted: str, session=None, db=None):
    query = select(Order)
    query = _narrow(query, wanted)
    await session.execute(query)
    await session.execute(db.queries.insert(db.Seen).values(name=wanted))
