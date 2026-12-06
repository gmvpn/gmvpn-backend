import unittest

from run_scheduled import publish_after_probe_sync


class FakeProbeQueue:
    enabled = True

    def __init__(self):
        self.results_available = False
        self.sync_calls = 0

    def sync_claims_and_results(self):
        self.sync_calls += 1
        return 1 if self.results_available else 0


class FakePublisher:
    def __init__(self, queue):
        self.queue = queue
        self.calls = []

    def publish(self, limit):
        self.calls.append((limit, self.queue.sync_calls, self.queue.results_available))
        return "published-sha"


class ScheduledProbePublicationTests(unittest.TestCase):
    def test_each_publish_imports_results_that_arrived_during_long_batch_run(self):
        queue = FakeProbeQueue()
        publisher = FakePublisher(queue)

        # First batch has no completed Probe result yet.
        ok, sha = publish_after_probe_sync(queue, publisher, limit=500)
        self.assertTrue(ok)
        self.assertEqual(sha, "published-sha")
        self.assertEqual(publisher.calls[-1], (500, 1, False))

        # A Probe result arrives while the scheduled operation is still running.
        queue.results_available = True
        ok, sha = publish_after_probe_sync(queue, publisher, limit=500)

        self.assertTrue(ok)
        self.assertEqual(sha, "published-sha")
        self.assertEqual(queue.sync_calls, 2)
        self.assertEqual(publisher.calls[-1], (500, 2, True))

    def test_sync_failure_skips_publish_and_preserves_existing_feed(self):
        class BrokenQueue(FakeProbeQueue):
            def sync_claims_and_results(self):
                raise RuntimeError("GitHub API unavailable")

        queue = BrokenQueue()
        publisher = FakePublisher(queue)

        ok, sha = publish_after_probe_sync(queue, publisher, limit=500)

        self.assertFalse(ok)
        self.assertIsNone(sha)
        self.assertEqual(publisher.calls, [])

    def test_disabled_probe_queue_keeps_existing_publish_behavior(self):
        queue = FakeProbeQueue()
        queue.enabled = False
        publisher = FakePublisher(queue)

        ok, sha = publish_after_probe_sync(queue, publisher, limit=25)

        self.assertTrue(ok)
        self.assertEqual(sha, "published-sha")
        self.assertEqual(queue.sync_calls, 0)
        self.assertEqual(publisher.calls, [(25, 0, False)])


if __name__ == "__main__":
    unittest.main()
