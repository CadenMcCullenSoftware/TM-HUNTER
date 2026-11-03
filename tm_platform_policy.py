"""Platform eligibility gate, not backend security validation."""
import sys

class MutationUnavailable(ValueError):
    pass

def platform_identifier():
    return sys.platform

def mutation_capabilities():
    current = platform_identifier()
    eligible = current == "linux"
    return {
        "platform": current,
        "read_only_scan": True,
        "mutation_platform_eligible": eligible,
        "hardened_backend_verified": False,
        "reason": (
            "Linux eligible; vault, filesystem and transaction checks still required"
            if eligible else
            "Quarantine and restoration disabled: Linux-first mutation policy"
        ),
    }

def require_linux_mutation():
    if platform_identifier() != "linux":
        raise MutationUnavailable(
            "Quarantine and restoration disabled on this platform; "
            "Linux-first mutation policy is active"
        )
