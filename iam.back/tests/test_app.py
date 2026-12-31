import unittest

from fastapi.testclient import TestClient

from src.main import create_app


class AppTests(unittest.TestCase):
    def test_liveness(self):
        with TestClient(create_app()) as client:
            response = client.get("/health/live")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {"status": "ok"})
