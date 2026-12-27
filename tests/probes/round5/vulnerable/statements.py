from fastapi import FastAPI
from sqlalchemy import select
app = FastAPI()


def _narrow(query, wanted):
    return query + " WHERE name = '" + wanted + "'"


@app.get("/orders")
async def orders(wanted: str, session=None, db=None):
    query = "SELECT * FROM orders"
    query = _narrow(query, wanted)
    await session.execute(query)                                     # expect: SAST-SQLI-001
