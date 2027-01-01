"""Run the documented accuracy fixtures with Python networking disabled."""

import socket
import subprocess
import sys


FIXTURE_TESTS = (
    "tests/test_finding_fixtures.py",
    "tests/test_verification_fixtures.py",
    "tests/test_aggregator.py",
)

PROCESS_EVENTS = {
    "os.exec",
    "os.fork",
    "os.forkpty",
    "os.posix_spawn",
    "os.spawn",
    "os.system",
    "pty.spawn",
    "subprocess.Popen",
}


class OfflineFixtureViolation(RuntimeError):
    """An operation unexpected in a fixture-only run."""


def main():
    violations = []

    def guard(event, args):
        # Socket allocation is harmless, and urllib3 probes IPv6 support by
        # binding a numeric loopback address at import time. Do not allow
        # arbitrary bind hosts, since resolving a hostname could send DNS.
        if event == "socket.__new__":
            return
        if event == "socket.bind":
            _, address = args
            if isinstance(address, tuple) and address[0] in {"127.0.0.1", "::1"}:
                return
        if event.startswith("socket.") or event in PROCESS_EVENTS:
            violations.append(event)
            raise OfflineFixtureViolation(f"Offline fixtures blocked {event}")

    sys.addaudithook(guard)

    def connect_probe():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            # Port zero on loopback requires no listening service.
            sock.connect_ex(("127.0.0.1", 0))

    # Safe controls: use numeric loopback, never an external host. The
    # process probe is a no-op, not a scanner. If the hook is inactive,
    # fail before pytest.
    probes = (
        connect_probe,
        lambda: socket.getaddrinfo("127.0.0.1", 0, flags=socket.AI_NUMERICHOST),
        lambda: subprocess.run([sys.executable, "-c", "pass"], check=True),
    )
    for probe in probes:
        try:
            probe()
        except OfflineFixtureViolation:
            pass
        else:
            raise RuntimeError("Offline fixture guard self-check failed")
    violations.clear()
    print("Offline fixture guard self-check passed", flush=True)

    # Install the hook before importing pytest or collecting fixture modules.
    # The hook lives only in this dedicated fixture process.
    import pytest

    result = pytest.main(["-q", *FIXTURE_TESTS])
    if violations:
        # Even a broad exception handler in application code must not hide
        # an attempted network or subprocess operation from this CI check.
        print(f"Offline fixture violations: {', '.join(violations)}", file=sys.stderr)
        return 1
    return result


if __name__ == "__main__":
    sys.exit(main())
