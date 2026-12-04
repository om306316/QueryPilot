from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from backend.app.security.authorization import Role


class RegistrationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    email: str = Field(min_length=3, max_length=254)
    password: SecretStr = Field(min_length=15, max_length=128)
    organization_name: str = Field(min_length=1, max_length=120)


class LoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    email: str = Field(min_length=3, max_length=254)
    password: SecretStr = Field(min_length=1, max_length=128)
    organization_id: UUID


class CsrfData(BaseModel):
    csrf_token: str


class PasswordChangeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    current_password: SecretStr = Field(min_length=1, max_length=128)
    new_password: SecretStr = Field(min_length=15, max_length=128)


class IdentityData(BaseModel):
    user_id: UUID
    organization_id: UUID
    role: Role
    organization_name: str
