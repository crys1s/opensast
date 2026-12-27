from typing import Annotated
from fastapi import Depends


def get_current_user(token: str = Depends(oauth)):
    return User.find(token)


CurrentUser = Annotated[User, Depends(get_current_user)]
