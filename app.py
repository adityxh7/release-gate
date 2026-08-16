from fastapi import FastAPI
from pydantic import BaseModel
from typing import Dict, List


app = FastAPI()


class Workflow(BaseModel):
    trigger: str
    permissions: Dict[str, str]
    testsPassed: bool
    matrixComplete: bool
    failFast: bool
    actions: List[Dict[str, str]]
    environmentApproval: bool = False


class Image(BaseModel):
    multiStage: bool
    runsAsRoot: bool
    secretMode: str
    criticalVulnerabilities: int
    digestPinned: bool


class ReleaseRequest(BaseModel):
    target: str
    event: str
    ref: str
    workflow: Workflow
    image: Image


@app.post("/release-gate")
def release_gate(request: ReleaseRequest):
    violations = []

    # 1. Permissions must be exactly least privilege.
    expected_permissions = {
        "contents": "read",
        "packages": "write",
        "id-token": "none",
    }

    if request.workflow.permissions != expected_permissions:
        violations.append("EXCESS_PERMISSION")

    # 2. Pull requests must use pull_request.
    if request.event == "pull_request":
        if request.workflow.trigger != "pull_request":
            violations.append("UNSAFE_PR_TRIGGER")

    # 3. Tests must pass, matrix must be complete,
    #    and failFast must be false.
    if (
        not request.workflow.testsPassed
        or not request.workflow.matrixComplete
        or request.workflow.failFast
    ):
        violations.append("TESTS_INCOMPLETE")

    # 4. Action pinning.
    for action in request.workflow.actions:
        owner = action.get("owner", "")
        ref = action.get("ref", "")

        if owner != "actions":
            if (
                len(ref) != 40
                or any(c not in "0123456789abcdef" for c in ref)
            ):
                violations.append("MUTABLE_ACTION")
                break

    # 5. Image must be multi-stage.
    if not request.image.multiStage:
        violations.append("SINGLE_STAGE_IMAGE")

    # 6. Image must run as non-root.
    if request.image.runsAsRoot:
        violations.append("ROOT_RUNTIME")

    # 7. Secret must not be copied/embedded in image layers.
    if request.image.secretMode in {"arg", "copy"}:
        violations.append("SECRET_IN_LAYER")

    # 8. No critical vulnerabilities.
    if request.image.criticalVulnerabilities != 0:
        violations.append("CRITICAL_CVE")

    # 9. Image must be digest pinned.
    if not request.image.digestPinned:
        violations.append("UNPINNED_IMAGE")

    # 10. Production requirements.
    if request.target == "production":
        if (
            request.event != "push"
            or request.workflow.trigger != "push"
            or request.ref != "refs/heads/main"
        ):
            violations.append("INVALID_PRODUCTION_REF")

        if not request.workflow.environmentApproval:
            violations.append("APPROVAL_REQUIRED")

    decision = "promote" if not violations else "block"

    return {
        "decision": decision,
        "violations": violations,
    }