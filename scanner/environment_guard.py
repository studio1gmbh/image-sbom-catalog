"""Read-only checks for the selected publisher environment, not policy approval.

Administrators must independently verify and monitor all rules and bypasses.
These non-atomic API reads cannot prove policy was unchanged at secret release
or at a subsequent push, and do not authorize any publisher.
"""

import os
import sys

from scanner.artifact import COMMIT
from scanner.scan import ScanError
from scanner.staging_verify import GitHub


REPOSITORY = "studio1gmbh/image-sbom-catalog"
ENVIRONMENT = "catalog-publisher"
WORKFLOW = ".github/workflows/issue-scan-staging.yml"


def verify_context(env):
    sha = env.get("WORKFLOW_SHA")
    if (env.get("GITHUB_REPOSITORY") != REPOSITORY
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("GITHUB_EVENT_NAME") not in ("issues", "schedule", "workflow_dispatch")
            or env.get("GITHUB_RUN_ATTEMPT") != "1"
            or not isinstance(sha, str) or not COMMIT.fullmatch(sha)
            or env.get("GITHUB_SHA") != sha
            or env.get("WORKFLOW_REF") != REPOSITORY + "/" + WORKFLOW + "@refs/heads/main"):
        raise ScanError("Expected first-attempt protected main workflow context")


def verify_environment(api):
    """Require one exact main branch policy, and no tag or wildcard policies."""
    env = api.json("/environments/" + ENVIRONMENT)
    if (type(env) is not dict or env.get("name") != ENVIRONMENT
            or type(env.get("id")) is not int or env["id"] <= 0
            or env.get("deployment_branch_policy") !=
            {"protected_branches": False, "custom_branch_policies": True}):
        raise ScanError("Publisher environment lacks an explicit branch policy")
    policies = api.json("/environments/" + ENVIRONMENT
                        + "/deployment-branch-policies?per_page=100&page=1")
    if (type(policies) is not dict or type(policies.get("total_count")) is not int
            or policies["total_count"] != 1 or type(policies.get("branch_policies")) is not list
            or len(policies["branch_policies"]) != 1):
        raise ScanError("Publisher environment must have exactly one deployment branch policy")
    policy = policies["branch_policies"][0]
    if (type(policy) is not dict or policy.get("name") != "main"
            or policy.get("type") != "branch"
            or type(policy.get("id")) is not int or policy["id"] <= 0):
        raise ScanError("Publisher environment must allow only the main branch")
    return env["id"], policy["id"]


def main():
    try:
        verify_context(os.environ)
        api = GitHub(REPOSITORY, os.environ.get("GH_TOKEN"))
        verify_environment(api)
        print("Environment policy checked; independent administrative approval is still required.")
    except (ScanError, OSError, ValueError, TypeError, KeyError) as exc:
        print(str(exc) if isinstance(exc, ScanError) else "Environment policy check failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
