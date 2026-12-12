"""Use UTM for the Windows workload, sharing its guest protocol with local and CI jobs."""

import time

from .local_receipt import WindowsBuildEvidenceError, require_windows_build_evidence
from .parallels import MONITOR_STALE_SECONDS, WindowsMachine, WindowsRunner
from .utm import UTMWindowsLifecycle
from .utm_transport import UTMTransport
from .vm import DEFAULT_BOOT_TIMEOUT


class UTMWindowsRunner(WindowsRunner):
    # The interactive Task Scheduler worker stays alive inside the job VM.
    breakaway_from_job = False

    def start_monitor(self, timeout=30):
        deadline = time.monotonic() + timeout
        if self._monitor_snapshot(deadline=deadline)["phase"] != "absent":
            raise RuntimeError("Windows runner control is already claimed")

    def _monitor_snapshot(self, *, deadline=None):
        if self.state is not None and self.state["phase"] == "exited":
            return self.state
        if deadline is None:
            deadline = time.monotonic() + MONITOR_STALE_SECONDS
        # Session 0 can read the protected ownership files without disturbing
        # focus in the interactive desktop while the runner executes tests.
        state = self.request("status", deadline=deadline, user=False)
        self._accept_state(state)
        return state


class UTMWindows(UTMWindowsLifecycle, UTMTransport, WindowsMachine):
    runner_class = UTMWindowsRunner

    def create(self):
        evidence = require_windows_build_evidence(self.profile)
        super().create()
        if evidence is None:
            return
        identity, capability = evidence
        if identity != dict(self.receipt["baseIdentity"], baseline=self.profile["baseline"]):
            raise WindowsBuildEvidenceError(
                "Windows build evidence belongs to a different UTM base"
            )
        self.receipt["windowsBuildEvidence"] = capability
        self.save()

    def info(self):
        guest = super().info()
        if provisioning := self.profile.get("provisioning_sha256"):
            self.receipt["windowsProvisioning"] = self._verify_provisioning_receipt(provisioning)
            self.save()
        return guest

    def wait_for_windows_desktop(self, *, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + self.profile.get("boot_timeout", DEFAULT_BOOT_TIMEOUT)
        self.prepare_guest(deadline=deadline)
        super().wait_for_windows_desktop(deadline=deadline)
