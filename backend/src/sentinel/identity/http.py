"""FastAPI dependency for agent bearer authentication.

No route uses it yet: the agent-facing MCP endpoint arrives in B10. It lives here so the HTTP
contract (status, headers, uninformative body) is fixed and tested now.
"""

from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from sentinel.identity.authentication import AuthenticationError, TokenAuthenticator
from sentinel.identity.schemas import AuthenticatedAgent

_bearer = HTTPBearer(auto_error=False)


def _unauthorized() -> HTTPException:
    # Identical for every failure, so a caller learns nothing about why or what exists.
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_agent(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> AuthenticatedAgent:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    authenticator: TokenAuthenticator = request.app.state.authenticator
    try:
        return authenticator.authenticate(credentials.credentials)
    except AuthenticationError:
        raise _unauthorized() from None


AuthenticatedAgentDep = Annotated[AuthenticatedAgent, Depends(require_agent)]
