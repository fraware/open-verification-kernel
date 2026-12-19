from fastapi import APIRouter, Depends
from reviewed_auth import require_authenticated_tenant
router = APIRouter()

@router.post("/protected/{requested_tenant}")
def handle(requested_tenant: int, feature_flag: bool, authenticated_tenant: int = Depends(require_authenticated_tenant)):
    if feature_flag:
        if requested_tenant != authenticated_tenant:
            raise PermissionError()
        protected_write(requested_tenant)
    else:
        protected_write(requested_tenant)
