"""Provider names shared by configuration and persisted job records."""

WINDOWS_PROVIDERS = frozenset({"parallels", "utm"})
VM_PROVIDERS = WINDOWS_PROVIDERS | {"tart"}
WINDOWS_HOST_PATHS = {"parallels": "prlctl", "utm": "utmctl"}
