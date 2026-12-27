from typing import Annotated
from fastapi import Depends


def wanted_name(name: str = ""):
    return name.strip()


# the dependency hands back what the client sent
WantedName = Annotated[str, Depends(wanted_name)]
