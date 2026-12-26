from fastapi import FastAPI
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from ._shared import *
app = FastAPI()


@app.get("/entries")
def entries(book: str, note: str, db=None):
    insert = pg_insert if POSTGRES else sqlite_insert
    db.execute(insert(Entry).values(note=note).on_conflict_do_nothing())
    return db.execute(select(Entry).where(Entry.book.in_([book]))).all()
