"""Reference: AgentPin credential verification as a FastAPI dependency.

Usage:
    pip install fastapi uvicorn agentpin
    AGENTPIN_AUDIENCE=your-domain.example \\
        uvicorn examples.fastapi_middleware:app --reload

This is example code — copy and adapt for your own server.
"""

import os
import threading

from fastapi import Depends, FastAPI, HTTPException, Request

from agentpin import KeyPinStore, VerificationResult, VerifierConfig, verify_credential
from agentpin.transport import http_extract_credential

app = FastAPI(title="AgentPin Example Server")

# The ``aud`` every credential must carry: this service's own domain. Without
# it a credential issued for another service would be accepted here.
AUDIENCE = os.environ.get("AGENTPIN_AUDIENCE")
if not AUDIENCE:
    raise RuntimeError(
        "Set AGENTPIN_AUDIENCE to this service's domain (the expected aud)"
    )

# TOFU key pins. In-memory here; persist it (``pin_store.to_json()``) in a
# real deployment so pins survive a restart.
pin_store = KeyPinStore()
pin_lock = threading.Lock()
config = VerifierConfig()


def get_verified_agent(request: Request) -> VerificationResult:
    """FastAPI dependency that verifies the AgentPin credential.

    A request whose credential is missing, malformed or fails verification is
    rejected with 401 and never reaches the route. Declared ``def`` (not
    ``async def``) so FastAPI runs the blocking discovery fetch in its
    threadpool.
    """
    auth = request.headers.get("authorization")
    if not auth:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    try:
        jwt = http_extract_credential(auth)
        # Online verification: fetches the issuer's discovery and revocation
        # documents. Use verify_credential_offline / verify_credential_with_resolver
        # with a trust bundle to verify without network access.
        with pin_lock:
            result = verify_credential(jwt, pin_store, AUDIENCE, config)
    except Exception as e:
        raise HTTPException(status_code=401, detail=str(e))
    if result.valid is not True:
        raise HTTPException(
            status_code=401, detail=result.error_code or "verification failed"
        )
    return result


@app.get("/protected")
async def protected_route(agent: VerificationResult = Depends(get_verified_agent)):
    return {"message": f"Authenticated as {agent.agent_id} (issuer {agent.issuer})"}


@app.get("/health")
async def health():
    return {"status": "ok"}
