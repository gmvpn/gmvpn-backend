import unittest

from run_scheduled import enqueue_probe_jobs_until_empty, publish_after_probe_sync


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


class FakeEnqueueQueue:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def enqueue(self, limit):
        self.calls += 1
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class ScheduledProbeQueueDispatchTests(unittest.TestCase):
    def test_drains_all_queue_chunks_without_waiting_for_probe_results(self):
        queue = FakeEnqueueQueue([1, 2, 0])

        total = enqueue_probe_jobs_until_empty(queue, limit=20)

        self.assertEqual(total, 3)
        self.assertEqual(queue.calls, 3)

    def test_queue_api_failure_propagates_and_prevents_false_confirmation(self):
        queue = FakeEnqueueQueue([1, RuntimeError("GitHub API unavailable")])

        with self.assertRaisesRegex(RuntimeError, "GitHub API unavailable"):
            enqueue_probe_jobs_until_empty(queue, limit=20)

        self.assertEqual(queue.calls, 2)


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
