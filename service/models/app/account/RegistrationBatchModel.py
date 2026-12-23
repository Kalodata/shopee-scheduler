from typing import Optional

from pydantic import BaseModel


class RegistrationJob(BaseModel):
    email: str
    mail_code: str
    password: str
    region_code: str = "vn"


class RegistrationBatchResult(BaseModel):
    email: str
    context: Optional[object] = None
    error: Optional[str] = None
