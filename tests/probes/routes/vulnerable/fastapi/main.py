from fastapi import APIRouter, Depends, FastAPI

from .auth import get_current_user
from .db import Note, session

app = FastAPI()
router = APIRouter(prefix="/notes")


@router.get("/")
def list_notes(user=Depends(get_current_user)):
    return session.query(Note).filter(Note.owner_id == user.id).all()


@router.get("/{note_id}")
def read_note(note_id: int, user=Depends(get_current_user)):
    return session.get(Note, note_id)


@router.delete("/{note_id}")
def delete_note(note_id: int):
    session.delete(session.get(Note, note_id))
    session.commit()


app.include_router(router)
