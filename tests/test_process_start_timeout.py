import threading
import time
import unittest
from unittest.mock import patch

from app.tester import ConfigTester


class FakeConnection:
    def close(self):
        pass

    def poll(self, _timeout):
        return False

    def recv(self):
        raise EOFError


class FakeProcess:
    def __init__(self, target, args, name, started_event):
        self.target = target
        self.args = args
        self.name = name
        self.started_event = started_event
        self.pid = None
        self.exitcode = None

    def start(self):
        # Simulate multiprocessing.Process.start() hanging longer than its
        # configured startup budget, then returning after the caller moved on.
        time.sleep(0.8)
        self.pid = 12345
        self.started_event.set()

    def is_alive(self):
        return False

    def join(self, timeout=None):
        pass

    def close(self):
        pass


class FakeContext:
    def __init__(self, started_event):
        self.started_event = started_event

    def Pipe(self, duplex=False):
        return FakeConnection(), FakeConnection()

    def Process(self, target, args, name):
        return FakeProcess(target, args, name, self.started_event)


class ProcessStartTimeoutTests(unittest.TestCase):
    def test_blocked_process_start_returns_inconclusive_within_startup_budget(self):
        started_event = threading.Event()
        with patch.dict(
            "os.environ",
            {
                "DISABLE_DIRECT_INTERNET_MONITOR": "1",
                "PROXY_TEST_START_TIMEOUT": "0.05",
            },
        ):
            tester = ConfigTester(None)
            with patch(
                "app.tester.multiprocessing.get_context",
                return_value=FakeContext(started_event),
            ):
                started_at = time.monotonic()
                result = tester._run_test_with_hard_timeout(
                    "vless://uuid@example.com:443?security=tls",
                    stage="health",
                    timeout_seconds=1,
                )
                elapsed = time.monotonic() - started_at

        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("process startup timed out", result["details"])
        self.assertLess(elapsed, 0.5)
        self.assertTrue(started_event.wait(2))


if __name__ == "__main__":
    unittest.main()
