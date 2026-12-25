import hashlib
import unittest

import detector


class MockDetectorTests(unittest.TestCase):
    def test_same_image_digest_returns_the_same_demo_result(self):
        digest = hashlib.sha256(b"sample scan bytes").hexdigest()
        first = detector._mock_predict(digest)
        second = detector._mock_predict(digest)
        self.assertEqual(first, second)
        self.assertEqual(first["mode"], "mock")
        self.assertIn("pixels were not analyzed", first["note"])


if __name__ == "__main__":
    unittest.main()
