from fastapi import FastAPI
import sqlalchemy
from ._shared import *
app = FastAPI()


def select(table):
    return "SELECT * FROM " + table


@app.get("/entries")
def entries(book: str, db=None):
    return db.execute(select(book)).all()                            # expect: SAST-SQLI-001
