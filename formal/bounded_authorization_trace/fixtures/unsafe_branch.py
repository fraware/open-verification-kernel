from typing import Annotated
from fastapi import APIRouter, Depends, Path
from reviewed_auth import require_authenticated_tenant
router = APIRouter()

@router.post("/protected/{requested_tenant}")
def handle(requested_tenant: Annotated[int, Path(ge=0)], feature_flag: bool, authenticated_tenant: int = Depends(require_authenticated_tenant)):
    if feature_flag:
        if requested_tenant != authenticated_tenant:
            raise PermissionError()
        protected_write(requested_tenant)
    else:
        protected_write(requested_tenant)
