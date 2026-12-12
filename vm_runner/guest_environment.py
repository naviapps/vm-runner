"""Reserve and populate VM Runner's guest metadata."""

OWNED_VM_OPT_IN = "VM_RUNNER_OWNED_VM"
RESERVED = (
    "VM_RUNNER_ARTIFACTS_DIR",
    "VM_RUNNER_SOURCE_MANIFEST",
    "VM_RUNNER_SOURCE_FILES",
    "VM_RUNNER_SOURCE_FILES_SHA256",
    "VM_RUNNER_SOURCE_COMMIT",
    "VM_RUNNER_SOURCE_FINGERPRINT",
    "VM_RUNNER_TOOLS_ROOT",
    "VM_RUNNER_PREPARED_MANIFEST_SHA256",
    "VM_RUNNER_DOTNET_X64_BIN",
    "VM_RUNNER_SDK_TOOLING_X64_SOURCE",
)


def guest_environment(values):
    """Populate job metadata and explicitly clear unavailable values."""
    if values.keys() - RESERVED - {OWNED_VM_OPT_IN}:
        raise ValueError("Use canonical VM Runner names to generate the guest environment")
    return dict.fromkeys(RESERVED) | values


def reject_reserved_environment(environment):
    """Keep caller-supplied overrides separate from generated guest properties."""
    for name in environment:
        if isinstance(name, str) and name.upper() in RESERVED:
            raise ValueError(f"{name} is reserved for VM Runner")
