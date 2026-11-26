import asyncio
import unittest
from physical_protocols.profiles import Observation
from physical_protocols.subscription import LatestValuePublisher

class SubscriptionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.publisher = LatestValuePublisher()
        self.queue = asyncio.Queue(maxsize=1)
        self.publisher._subscribers.add(self.queue)

    async def asyncTearDown(self):
        self.publisher._subscribers.discard(self.queue)

    async def test_latest_value_drops_stale_pending(self):
        for value in (1.0, 2.0, 3.0):
            self.publisher.publish(Observation('s', value, 'Cel', 1))
        frame = self.queue.get_nowait()
        self.assertEqual(Observation.parse(frame.payload).value, 3.0)
        self.assertEqual(frame.sequence, 3)

    async def test_subscriber_registered(self):
        self.assertEqual(self.publisher.subscribers, 1)

    async def test_invalid_observation_not_published(self):
        with self.assertRaises(ValueError):
            self.publisher.publish(Observation('s', float('nan'), 'Cel', 1))
        self.assertEqual(self.publisher._sequence, 0)

if __name__ == '__main__':
    unittest.main()
