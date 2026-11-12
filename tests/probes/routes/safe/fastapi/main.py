from fastapi import APIRouter, Depends, FastAPI, HTTPException

from .auth import get_current_user
from .db import Note, session

app = FastAPI()
router = APIRouter(prefix="/notes", dependencies=[Depends(get_current_user)])


@router.get("/")
def list_notes(user=Depends(get_current_user)):
    return session.query(Note).filter(Note.owner_id == user.id).all()


@router.get("/{note_id}")
def read_note(note_id: int, user=Depends(get_current_user)):
    note = session.get(Note, note_id)
    if note is None or note.owner_id != user.id:
        raise HTTPException(404)
    return note


@router.delete("/{note_id}")
def delete_note(note_id: int, user=Depends(get_current_user)):
    session.query(Note).filter(Note.id == note_id, Note.owner_id == user.id).delete()
    session.commit()


app.include_router(router)
