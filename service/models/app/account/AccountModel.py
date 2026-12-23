from pydantic import BaseModel, Field


class AccountResult(BaseModel):
    userid: int | None = None
    username: str = ""
    session_token: str = Field("", repr=False)
    registered: bool = False
    registration_uncertain: bool = False
    complete: bool = False
    steps: dict[str, dict] = Field(default_factory=dict)
