import hashlib
import io
import pyzipper
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

import main
from app.apt_samples import AptSampleStore


class AptSampleStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.sample_root = self.root / "samples"
        self.sample_root.mkdir()
        self.payload = b"MZ" + b"sample" * 40
        self.sha = hashlib.sha256(self.payload).hexdigest()
        (self.sample_root / self.sha).write_bytes(self.payload)
        self.store = AptSampleStore(self.root, self.root / "usage.sqlite3", 1, 1024)

    def tearDown(self):
        self.temporary.cleanup()

    def test_list_is_paginated_and_only_exposes_sha_named_regular_files(self):
        result = self.store.list_samples()
        self.assertEqual(result["samples"], [{"sha256": self.sha, "file_size": len(self.payload)}])
        self.assertIsNone(result["next_cursor"])

    def test_list_reads_available_manifest_metadata(self):
        (self.root / 'manifest.csv').write_text(
            f'sha256,filetype,category,family,date\n{self.sha},exe64,Trojan,Agent,2026-01-02\n',
            encoding='utf-8',
        )
        sample = self.store.list_samples()['samples'][0]
        self.assertEqual(sample['filetype'], 'exe64')
        self.assertEqual(sample['family'], 'Agent')

    def test_sample_identity_is_verified(self):
        sample = self.store.verify_sample(self.sha, self.store.sample_path(self.sha))
        self.assertEqual(sample.read(), self.payload)
        sample.close()
        with self.assertRaises(HTTPException) as raised:
            self.store.verify_sample("a" * 64, self.store.sample_path(self.sha))
        self.assertEqual(raised.exception.status_code, 503)

    def test_range_parsing_supports_full_partial_and_suffix_requests(self):
        self.assertEqual(self.store.parse_range(None, 100), (0, 99, 200))
        self.assertEqual(self.store.parse_range("bytes=10-19", 100), (10, 19, 206))
        self.assertEqual(self.store.parse_range("bytes=-10", 100), (90, 99, 206))
        with self.assertRaises(HTTPException) as raised:
            self.store.parse_range("bytes=100-", 100)
        self.assertEqual(raised.exception.status_code, 416)

    def test_daily_file_and_byte_limits_are_per_user(self):
        self.store.reserve_download(10, len(self.payload))
        self.assertEqual(self.store.usage(10)["files_used"], 1)
        with self.assertRaises(HTTPException) as raised:
            self.store.reserve_download(10, 1)
        self.assertEqual(raised.exception.status_code, 429)
        self.store.reserve_download(11, len(self.payload))
        with self.assertRaises(HTTPException) as raised:
            self.store.reserve_download(12, 1025)
        self.assertEqual(raised.exception.status_code, 429)


class AptSampleRouteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "samples").mkdir()
        self.payload = b"MZ" + b"apt-sample" * 30
        self.sha = hashlib.sha256(self.payload).hexdigest()
        (self.root / "samples" / self.sha).write_bytes(self.payload)
        self.store = AptSampleStore(self.root, self.root / "usage.sqlite3", 10, 1024 * 1024)
        self.store_patch = patch.object(main, "apt_sample_store", self.store)
        self.rate_patch = patch.object(main, "_apt_rate_limit", new_callable=AsyncMock)
        self.store_patch.start()
        self.rate_patch.start()
        self.session_patch = patch.object(main, "_apt_session_identity", new_callable=AsyncMock,
                                          return_value={"id": 10, "role": "advanced"})
        self.key_patch = patch.object(main, "_apt_api_identity", new_callable=AsyncMock,
                                      return_value={"user_id": 10, "role": "advanced"})
        self.session_patch.start()
        self.key_patch.start()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")

    async def asyncTearDown(self):
        await self.client.aclose()
        self.key_patch.stop()
        self.session_patch.stop()
        self.rate_patch.stop()
        self.store_patch.stop()
        self.temporary.cleanup()

    async def test_session_list_includes_usage_and_download_is_encrypted(self):
        response = await self.client.get("/apt/samples")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["samples"][0]["sha256"], self.sha)
        self.assertEqual(response.json()["download_usage"]["files_used"], 0)
        download = await self.client.get(f"/apt/samples/{self.sha}/download")
        self.assertEqual(download.status_code, 200)
        self.assertIn('.zip', download.headers['content-disposition'])
        with pyzipper.AESZipFile(io.BytesIO(download.content)) as archive:
            archive.setpassword(b'infected')
            self.assertEqual(archive.read(f'{self.sha}.exe'), self.payload)
        with pyzipper.AESZipFile(io.BytesIO(download.content)) as archive:
            archive.setpassword(b'wrong')
            with self.assertRaises(RuntimeError):
                archive.read(f'{self.sha}.exe')

    async def test_api_key_routes_can_list_and_download_one_sha(self):
        response = await self.client.get("/api/v1/apt/samples", headers={"Authorization": "Bearer test"})
        self.assertEqual(response.status_code, 200)
        download = await self.client.get(f"/api/v1/apt/samples/{self.sha}/download",
                                         headers={"Authorization": "Bearer test"})
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.content, self.payload)


if __name__ == "__main__":
    unittest.main()
