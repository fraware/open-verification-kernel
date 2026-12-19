from fastapi import APIRouter
router = APIRouter()

@router.post("/protected/{requested_tenant}")
def handle(requested_tenant: int, authenticated_tenant: int, feature_flag: bool):
    if feature_flag:
        if requested_tenant != authenticated_tenant:
            raise PermissionError()
        protected_write(requested_tenant)
    else:
        protected_write(requested_tenant)
