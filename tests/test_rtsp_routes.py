"""Exercise the real viewer routes with fake model imports, without CUDA/camera."""
import importlib.util
import os
import sys
import time
import unittest
from unittest.mock import MagicMock, patch
from pathlib import Path

from test_auth import CONFIG, PASSWORD


class ViewerRouteTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, dict(CONFIG, YUNET_RTSP_URL="rtsp://example.invalid/test"), clear=True)
        env.start()
        self.addCleanup(env.stop)
        ort = MagicMock()
        ort.get_available_providers.return_value = ["CUDAExecutionProvider"]
        ort.InferenceSession.return_value.get_providers.return_value = ["CUDAExecutionProvider"]
        mocks = {name: MagicMock() for name in ("cv2", "numpy", "preprocess", "postprocess")}
        mocks["onnxruntime"] = ort
        with patch.dict(sys.modules, mocks):
            path = Path(__file__).resolve().parents[1] / "src" / "main_rtsp.py"
            spec = importlib.util.spec_from_file_location("test_viewer_module", path)
            self.module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.module)
        self.client = self.module.app.test_client()

    def test_real_video_endpoint_and_readiness(self):
        self.assertEqual(self.client.get("/video").status_code, 401)
        self.assertEqual(self.client.get("/readyz").status_code, 503)
        self.assertEqual(self.client.get("/healthz").status_code, 200)
        self.module.state.image = b"fake-jpeg"
        self.module.state.last_image_at = time.monotonic()
        self.assertEqual(self.client.get("/readyz").status_code, 200)
        token = self.client.post("/auth/token", json={
            "username": "operator", "password": PASSWORD}).json["access_token"]
        response = self.client.get("/video", headers={"Authorization": "Bearer " + token}, buffered=False)
        try:
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"fake-jpeg", next(iter(response.response)))
        finally:
            response.close()
        self.assertEqual(list(self.module.stream(time.time() - 1)), [])
        self.module.state.last_image_at -= 20
        self.assertEqual(self.client.get("/readyz").status_code, 503)

    def test_viewer_cookie_and_stream_limit(self):
        self.client.get("/login")
        with self.client.session_transaction() as session:
            csrf = session["csrf"]
        self.assertEqual(self.client.post("/login", data={
            "username": "operator", "password": PASSWORD, "csrf": csrf}).status_code, 303)
        self.assertIn(b"Sign out", self.client.get("/").data)
        self.module.state.image = b"fake-jpeg"
        responses = []
        try:
            for _ in range(8):
                response = self.client.get("/video", buffered=False)
                self.assertEqual(response.status_code, 200)
                responses.append(response)
            self.assertEqual(self.client.get("/video").status_code, 503)
            responses.pop().close()
            response = self.client.get("/video", buffered=False)
            self.assertEqual(response.status_code, 200)
            responses.append(response)
        finally:
            for response in responses:
                response.close()


if __name__ == "__main__":
    unittest.main()
