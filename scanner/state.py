"""Pure request state transitions; persistence and atomic fencing are caller duties.

Times are non-negative integer Unix seconds. A plan must come from authorized
requests; validation here checks identity and consistency, not authorization.
Issue references are canonical decimal issue numbers for this repository.
Commit every transition atomically with compare-and-swap before acting on it.
Each attempted claim needs a caller-generated unique claim ID, including claims
that lose a compare-and-swap race. The publisher must also enforce the active
fence when committing side effects; state transitions alone cannot do that.
The task's ``run`` is only a local restart generation, not a GitHub run ID;
``attempt`` counts task tries, not GitHub workflow-run attempts.
Index resolution records either a selected ARM manifest or an explicit absence;
selected ARM manifests use the same scan identity as primary scans. Resolution
and scan publication are separate tasks. This module performs neither action.
"""

from copy import deepcopy
import json
import re

from scanner.artifact import COMMIT, WORKFLOW_PATH
from scanner.plan import identity, plan_requests
from scanner.scan import DIGEST, ScanError


class StateError(ValueError):
    """Invalid state or transition."""


_TASK_FIELDS = {
    "identity", "status", "run", "attempt", "created_at", "updated_at",
    "available_at", "lease_until", "claim_id",
}
_KINDS = ("scans", "indexes")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}\Z")
_PUBLICATION_FIELDS = {
    "repository_id", "workflow_id", "workflow_path", "head_sha", "run_id",
    "job_id", "artifact_id", "archive_digest", "approval_authority",
    "approval_id", "approval_digest",
}
_MODEL_A_PUBLICATION_FIELDS = {
    "repository_id", "workflow_id", "workflow_path", "head_sha", "run_id",
    "job_id", "artifact_id", "archive_digest", "validation_job_id",
    "validated_artifact_id", "sbom_digest", "environment_id", "environment_policy_id", "trust_model",
}


def _time(value):
    if type(value) is not int or value < 0:
        raise StateError("Expected non-negative integer timestamp")


def _claim_id(value):
    return type(value) is str and 0 < len(value) <= 256


def _issue_ref(value):
    return (type(value) is str and 0 < len(value) <= 20
            and value.isascii() and value.isdecimal() and value[0] != "0")


def _plan(plan, extra_scans=()):
    if type(plan) is not dict or set(plan) != {"requests", "scans", "indexes"}:
        raise StateError("Invalid plan")
    if any(type(plan[k]) is not dict for k in plan):
        raise StateError("Invalid plan collections")
    try:
        bodies = []
        repos = []
        for entry in plan["requests"].values():
            request = entry["request"]
            repos.append(request["repository"])
            bodies.append(json.dumps(request, ensure_ascii=True, separators=(",", ":"), allow_nan=False))
        expected = plan_requests(bodies, {"docker_hub_namespaces": [], "docker_hub_repositories": repos})
        for scan in extra_scans:
            body = json.dumps(scan, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
            extra = plan_requests([body], {"docker_hub_namespaces": [],
                                          "docker_hub_repositories": [scan["repository"]]})
            expected["scans"].update(extra["scans"])
        if plan != expected:
            raise StateError("Plan identities or references do not match")
    except (KeyError, TypeError, ValueError, RecursionError, ScanError) as exc:
        raise StateError("Invalid plan") from exc


def new_state():
    """Return an empty version 3 JSON-compatible state."""
    return {"version": 3, "issues": {}, "requests": {}, "scans": {}, "indexes": {}}


def _arm_identity(index, digest):
    return {"registry": index["registry"], "repository": index["repository"],
            "manifest-digest": digest, "platform": "linux/arm64"}


def _new_task(identity_fields, now, kind):
    task = {
        "identity": deepcopy(identity_fields), "status": "pending", "run": 1,
        "attempt": 0, "created_at": now, "updated_at": now,
        "available_at": now, "lease_until": None, "claim_id": None,
    }
    if kind == "indexes":
        task["resolution"] = None
    return task


def validate_state(state):
    """Reject malformed or internally inconsistent state; return None."""
    if (type(state) is not dict or set(state) != {"version", "issues", "requests", "scans", "indexes"}
            or type(state["version"]) is not int or state["version"] != 3
            or any(type(state[k]) is not dict for k in ("issues", "requests", "scans", "indexes"))):
        raise StateError("Invalid state envelope")
    if (any(not _issue_ref(ref) or type(request_id) is not str or request_id not in state["requests"]
            for ref, request_id in state["issues"].items())
            or set(state["issues"].values()) != set(state["requests"])):
        raise StateError("Invalid issue references")
    plan = {"requests": state["requests"], "scans": {}, "indexes": {}}
    extra_scans = []
    for kind in _KINDS:
        for key, task in state[kind].items():
            fields = _TASK_FIELDS | ({"resolution"} if kind == "indexes" else set())
            optional = {"run_binding"} | ({"publication"} if kind == "scans" else set())
            if (type(task) is not dict or not fields <= set(task)
                    or set(task) - fields - optional):
                raise StateError("Invalid task")
            binding = task.get("run_binding")
            if "run_binding" in task and binding is None:
                raise StateError("Invalid GitHub run binding")
            if binding is not None:
                if (type(binding) is not dict or set(binding) != {"active", "used"}
                        or type(binding["used"]) is not list or not 1 <= len(binding["used"]) <= 4096
                        or any(type(item) is not int or item <= 0 for item in binding["used"])
                        or len(set(binding["used"])) != len(binding["used"])
                        or (binding["active"] is not None and
                            (type(binding["active"]) is not int
                             or binding["active"] != binding["used"][-1]
                             or task["status"] != "running"))):
                    raise StateError("Invalid GitHub run binding")
            if "publication" in task:
                publication = task["publication"]
                if (type(publication) is not dict
                        or set(publication) not in (_PUBLICATION_FIELDS, _MODEL_A_PUBLICATION_FIELDS)
                        or task["status"] != "succeeded" or binding is None
                        or binding["active"] is not None
                        or any(type(publication[k]) is not int or publication[k] <= 0
                               for k in ("repository_id", "workflow_id", "run_id", "job_id", "artifact_id"))
                        or publication["run_id"] != binding["used"][-1]
                        or type(publication["head_sha"]) is not str or not COMMIT.fullmatch(publication["head_sha"])
                        or type(publication["workflow_path"]) is not str
                        or not WORKFLOW_PATH.fullmatch(publication["workflow_path"])
                        or type(publication["archive_digest"]) is not str
                        or not DIGEST.fullmatch(publication["archive_digest"])):
                    raise StateError("Invalid publication evidence")
                if set(publication) == _PUBLICATION_FIELDS:
                    if (type(publication["approval_digest"]) is not str
                            or not DIGEST.fullmatch(publication["approval_digest"])
                            or any(type(publication[k]) is not str or not _LABEL.fullmatch(publication[k])
                                   for k in ("approval_authority", "approval_id"))):
                        raise StateError("Invalid publication approval")
                elif (publication["trust_model"] != "administrative-environment"
                      or any(type(publication[k]) is not int or publication[k] <= 0
                             for k in ("validation_job_id", "validated_artifact_id",
                                       "environment_id", "environment_policy_id"))
                      or type(publication["sbom_digest"]) is not str
                      or not DIGEST.fullmatch(publication["sbom_digest"])):
                    raise StateError("Invalid administrative-environment publication evidence")
            plan[kind][key] = task["identity"]
            if (type(task["run"]) is not int or task["run"] < 1
                    or type(task["attempt"]) is not int or not 0 <= task["attempt"] <= 3):
                raise StateError("Invalid run or attempt")
            _time(task["created_at"])
            _time(task["updated_at"])
            if task["created_at"] > task["updated_at"]:
                raise StateError("Invalid task timestamps")
            status, attempt = task["status"], task["attempt"]
            available, lease = task["available_at"], task["lease_until"]
            claim_id = task["claim_id"]
            if status == "pending":
                _time(available)
                if lease is not None or claim_id is not None or attempt >= 3 or available < task["updated_at"]:
                    raise StateError("Invalid pending task")
                if attempt == 0 and available != task["updated_at"]:
                    raise StateError("Invalid initial task")
                if attempt > 0 and available != task["updated_at"] + (60, 120)[attempt - 1]:
                    raise StateError("Invalid retry delay")
            elif status == "running":
                _time(lease)
                if (available is not None or not _claim_id(claim_id)
                        or attempt < 1 or lease <= task["updated_at"]):
                    raise StateError("Invalid running task")
            elif status in ("succeeded", "failed"):
                if available is not None or lease is not None or claim_id is not None or attempt < 1:
                    raise StateError("Invalid terminal task")
                if status == "failed" and attempt != 3:
                    raise StateError("Invalid terminal failure")
            else:
                raise StateError("Invalid task status")
            if kind == "indexes":
                resolution = task["resolution"]
                if status != "succeeded":
                    if resolution is not None:
                        raise StateError("Unfinished index has a resolution")
                elif type(resolution) is not dict:
                    raise StateError("Missing index resolution")
                elif resolution in ({"outcome": "no-compatible-arm"}, {"outcome": "primary-is-arm"}):
                    try:
                        expected_platform = ("linux/amd64" if resolution["outcome"] == "no-compatible-arm"
                                             else "linux/arm64")
                        if task["identity"]["platform"] != expected_platform:
                            raise StateError("Index outcome does not match primary platform")
                    except (KeyError, TypeError) as exc:
                        raise StateError("Invalid index identity") from exc
                elif (set(resolution) == {"outcome", "manifest-digest", "scan"}
                      and resolution["outcome"] == "arm"
                      and type(resolution["manifest-digest"]) is str
                      and DIGEST.fullmatch(resolution["manifest-digest"])):
                    try:
                        arm = _arm_identity(task["identity"], resolution["manifest-digest"])
                        if (task["identity"]["platform"] != "linux/amd64"
                                or resolution["scan"] != identity("scan", arm)):
                            raise StateError("Invalid ARM scan link")
                    except (KeyError, TypeError) as exc:
                        raise StateError("Invalid index identity") from exc
                    extra_scans.append(arm)
                else:
                    raise StateError("Invalid index resolution")
    _plan(plan, extra_scans)


def add_plan(state, plan, now, issue_refs):
    """Merge a plan and issue-reference-to-request-ID map without restarting tasks."""
    validate_state(state)
    _plan(plan)
    _time(now)
    if (type(issue_refs) is not dict
            or any(not _issue_ref(ref) or type(request_id) is not str or request_id not in plan["requests"]
                   for ref, request_id in issue_refs.items())
            or set(issue_refs.values()) != set(plan["requests"])):
        raise StateError("Every planned request needs an issue reference")
    result = deepcopy(state)
    for ref, request_id in issue_refs.items():
        if ref in result["issues"] and result["issues"][ref] != request_id:
            raise StateError("Issue already references another request")
        result["issues"][ref] = request_id
    for key, entry in plan["requests"].items():
        if key in result["requests"] and result["requests"][key] != entry:
            raise StateError("Conflicting request")
        result["requests"][key] = deepcopy(entry)
    for kind in _KINDS:
        for key, identity in plan[kind].items():
            if key in result[kind]:
                if result[kind][key]["identity"] != identity:
                    raise StateError("Conflicting task")
            else:
                result[kind][key] = _new_task(identity, now, kind)
    validate_state(result)
    return result


def _task(state, kind, key, now):
    validate_state(state)
    _time(now)
    if type(kind) is not str or kind not in _KINDS or type(key) is not str or key not in state[kind]:
        raise StateError("Unknown task")
    task = state[kind][key]
    if now < task["updated_at"]:
        raise StateError("Time moved backwards")
    return task


def eligible(state, now):
    """Return sorted (kind, identity) pairs ready to claim or recover."""
    validate_state(state)
    _time(now)
    return sorted(
        (kind, key) for kind in _KINDS for key, task in state[kind].items()
        if (task["status"] == "pending" and task["available_at"] <= now)
        or (task["status"] == "running" and task["lease_until"] <= now)
    )


def claim(state, kind, key, now, lease_seconds, claim_id, *, github_run_id=None):
    """Claim an eligible pending task; return (new state, fencing token)."""
    task = _task(state, kind, key, now)
    if type(lease_seconds) is not int or lease_seconds <= 0 or not _claim_id(claim_id):
        raise StateError("Invalid lease duration")
    if task["status"] != "pending" or now < task["available_at"]:
        raise StateError("Task is not ready")
    binding = task.get("run_binding")
    if github_run_id is not None:
        if type(github_run_id) is not int or github_run_id <= 0:
            raise StateError("Invalid GitHub run ID")
        if binding is None and (task["run"] != 1 or task["attempt"] != 0):
            raise StateError("Earlier task attempts have no GitHub run binding")
        used = binding["used"] if binding is not None else []
        if github_run_id in used or len(used) >= 4096:
            raise StateError("GitHub run already used or run history full")
    elif binding is not None:
        raise StateError("A GitHub run ID is required for this task")
    result = deepcopy(state)
    task = result[kind][key]
    if github_run_id is not None:
        binding = task.setdefault("run_binding", {"active": None, "used": []})
        binding["used"].append(github_run_id)
        binding["active"] = github_run_id
    task.update(status="running", attempt=task["attempt"] + 1, updated_at=now,
                available_at=None, lease_until=now + lease_seconds, claim_id=claim_id)
    return result, [kind, key, task["run"], task["attempt"], claim_id]


def _claimed(state, token, now, *, require_unexpired=True):
    if (type(token) is not list or len(token) != 5 or type(token[0]) is not str
            or type(token[1]) is not str or type(token[2]) is not int or type(token[3]) is not int
            or not _claim_id(token[4])):
        raise StateError("Invalid fencing token")
    kind, key, run, attempt, claim_id = token
    task = _task(state, kind, key, now)
    if (task["status"] != "running" or (task["run"], task["attempt"], task["claim_id"]) != (run, attempt, claim_id)
            or (require_unexpired and now >= task["lease_until"])):
        raise StateError("Stale or expired claim")
    return kind, key


def _failure(task, now):
    task.update(updated_at=now, lease_until=None, claim_id=None)
    if "run_binding" in task:
        task["run_binding"]["active"] = None
    if task["attempt"] == 3:
        task.update(status="failed", available_at=None)
    else:
        task.update(status="pending", available_at=now + (60, 120)[task["attempt"] - 1])


def fail(state, token, now):
    """Record a claimed failure and schedule a retry, or terminally fail."""
    kind, key = _claimed(state, token, now)
    result = deepcopy(state)
    _failure(result[kind][key], now)
    return result


def succeed(state, token, now, *, publication_verified):
    """Complete a scan after the caller verifies its durable publication."""
    kind, key = _claimed(state, token, now)
    if kind != "scans" or publication_verified is not True:
        raise StateError("Verified durable publication required")
    result = deepcopy(state)
    result[kind][key].update(status="succeeded", updated_at=now, lease_until=None, claim_id=None)
    if "run_binding" in result[kind][key]:
        result[kind][key]["run_binding"]["active"] = None
    return result


def succeed_with_cas_fence(state, token, now, *, publication=None):
    """Prepare a scan completion for an atomic CAS commit with its SBOM.

    The lease makes recovery eligible; it does not revoke a claim by itself.
    Completion and recovery must compete on the exact same persisted head.
    Never use this transition without atomically committing its SBOM and state.
    """
    kind, key = _claimed(state, token, now, require_unexpired=False)
    if kind != "scans":
        raise StateError("Expected scan claim")
    result = deepcopy(state)
    result[kind][key].update(status="succeeded", updated_at=now, lease_until=None, claim_id=None)
    if "run_binding" in result[kind][key]:
        result[kind][key]["run_binding"]["active"] = None
    if publication is not None:
        result[kind][key]["publication"] = deepcopy(publication)
    validate_state(result)
    return result


def resolve_index(state, token, now, arm_digest, *, publication_verified):
    """Record a verified durable index result and enqueue/reuse its ARM scan.

    The caller verifies index membership and compatibility. None records no
    compatible ARM for amd64, or an already-ARM primary for arm64.
    """
    if publication_verified is not True:
        raise StateError("Verified durable index result required")
    return _resolve_index(state, token, now, arm_digest, require_unexpired=True)


def resolve_index_with_cas_fence(state, token, now, arm_digest):
    """Prepare a verified index result for CAS against the recovered claim."""
    return _resolve_index(state, token, now, arm_digest, require_unexpired=False)


def _resolve_index(state, token, now, arm_digest, *, require_unexpired):
    kind, key = _claimed(state, token, now, require_unexpired=require_unexpired)
    if kind != "indexes":
        raise StateError("Expected index claim")
    index = state[kind][key]["identity"]
    if arm_digest is not None and (type(arm_digest) is not str or not DIGEST.fullmatch(arm_digest)
                                   or index["platform"] != "linux/amd64"):
        raise StateError("Invalid ARM manifest")
    result = deepcopy(state)
    if arm_digest is None:
        resolution = {"outcome": ("primary-is-arm" if index["platform"] == "linux/arm64"
                                  else "no-compatible-arm")}
    else:
        arm = _arm_identity(index, arm_digest)
        arm_id = identity("scan", arm)
        if arm_id in result["scans"]:
            if result["scans"][arm_id]["identity"] != arm:
                raise StateError("Conflicting ARM scan identity")
        else:
            result["scans"][arm_id] = _new_task(arm, now, "scans")
        resolution = {"outcome": "arm", "manifest-digest": arm_digest, "scan": arm_id}
    result[kind][key].update(status="succeeded", updated_at=now, lease_until=None,
                             claim_id=None, resolution=resolution)
    if "run_binding" in result[kind][key]:
        result[kind][key]["run_binding"]["active"] = None
    validate_state(result)
    return result


def recover(state, kind, key, now):
    """Count an expired claim as a failure, scheduling its retry from now."""
    task = _task(state, kind, key, now)
    if task["status"] != "running" or now < task["lease_until"]:
        raise StateError("Task is not recoverable")
    result = deepcopy(state)
    _failure(result[kind][key], now)
    return result


def restart(state, kind, key, now):
    """Explicitly start a new run for a terminally failed task."""
    task = _task(state, kind, key, now)
    if task["status"] != "failed":
        raise StateError("Only failed tasks may be restarted")
    result = deepcopy(state)
    result[kind][key].update(status="pending", run=task["run"] + 1, attempt=0,
                             updated_at=now, available_at=now, lease_until=None, claim_id=None)
    return result


def request_details(state, request_id):
    """Return independent primary, index resolution, and ARM status."""
    validate_state(state)
    if type(request_id) is not str or request_id not in state["requests"]:
        raise StateError("Unknown request")
    entry = state["requests"][request_id]
    primary = state["scans"][entry["scan"]]["status"]
    resolution, arm = "not-required", "not-required"
    if "index" in entry:
        task = state["indexes"][entry["index"]]
        resolution = task["status"]
        if task["status"] != "succeeded":
            arm = "unresolved"
        elif task["resolution"]["outcome"] != "arm":
            arm = task["resolution"]["outcome"]
        else:
            arm = state["scans"][task["resolution"]["scan"]]["status"]
    return {"primary": primary, "resolution": resolution, "arm": arm}


def request_status(state, request_id):
    """Derive overall status without losing independent task statuses."""
    details = request_details(state, request_id)
    statuses = [details["primary"]]
    if details["resolution"] != "not-required":
        statuses.append(details["resolution"])
    if details["arm"] not in ("not-required", "unresolved", "no-compatible-arm", "primary-is-arm"):
        statuses.append(details["arm"])
    if "failed" in statuses:
        return "failed"
    if all(status == "succeeded" for status in statuses):
        return "succeeded"
    if "running" in statuses:
        return "running"
    return "pending"


def issue_status(state, issue_ref):
    """Return the aggregate status for one retained public issue reference."""
    validate_state(state)
    if type(issue_ref) is not str or issue_ref not in state["issues"]:
        raise StateError("Unknown issue reference")
    return request_status(state, state["issues"][issue_ref])
