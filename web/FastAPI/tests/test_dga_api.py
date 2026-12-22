import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import requests
from fastapi import HTTPException
from fastapi.testclient import TestClient

import main


def result_payload(verdict=2):
    return {
        'schema_version': '1', 'request_id': 'request-1',
        'hostname': 'example.com', 'feature_domain': 'example.com',
        'verdict': verdict, 'label': ('safe', 'malicious', 'suspicious')[verdict],
        'model_version': '27d-v1', 'duration_ms': 300.0, 'queue_wait_ms': 600.0,
        'models': [{'name': f'model-{index}', 'verdict': 0, 'score': .2, 'p_value': .3}
                   for index in range(10)],
    }


class DGAApiTests(unittest.TestCase):
    def call(self, upstream):
        with patch.object(main, '_account_identity', AsyncMock(return_value={'user': {'capabilities': ['detection.url']}})), patch.object(main.settings, 'dga_api_base', 'http://127.0.0.1:18023'), \
                patch.object(main.settings, 'dga_timeout_seconds', 120), \
                patch('main.requests.post', side_effect=upstream) as post:
            response = asyncio.run(main._dga_predict(main.DGAPredictRequest(input='https://example.com/path')))
        post.assert_called_once_with(
            'http://127.0.0.1:18023/v1/predict',
            json={'input': 'https://example.com/path'}, timeout=(3, 120))
        return response

    def test_proxy_returns_three_state_result_and_queue_wait(self):
        response = self.call(lambda *args, **kwargs: SimpleNamespace(
            status_code=200, json=lambda: result_payload(2)))
        self.assertEqual(response['verdict'], 2)
        self.assertEqual(response['label'], 'suspicious')
        self.assertEqual(response['queue_wait_ms'], 600.0)
        self.assertEqual(len(response['models']), 10)

    def test_queue_full_maps_to_retry_message(self):
        with self.assertRaises(HTTPException) as caught:
            self.call(lambda *args, **kwargs: SimpleNamespace(
                status_code=503, json=lambda: {'error': 'queue_full'}))
        self.assertEqual(caught.exception.status_code, 503)
        self.assertIn('稍后重新提交', caught.exception.detail)

    def test_invalid_input_from_dga_is_422(self):
        with self.assertRaises(HTTPException) as caught:
            self.call(lambda *args, **kwargs: SimpleNamespace(
                status_code=422, json=lambda: {'message': 'invalid domain'}))
        self.assertEqual(caught.exception.status_code, 422)

    def test_timeout_is_gateway_timeout(self):
        with patch.object(main, '_account_identity', AsyncMock(return_value={'user': {'capabilities': ['detection.url']}})), patch.object(main.settings, 'dga_api_base', 'http://127.0.0.1:18023'), \
                patch.object(main.settings, 'dga_timeout_seconds', 120), \
                patch('main.requests.post', side_effect=requests.Timeout):
            with self.assertRaises(HTTPException) as caught:
                asyncio.run(main._dga_predict(main.DGAPredictRequest(input='example.com')))
        self.assertEqual(caught.exception.status_code, 504)

    def test_rejects_incomplete_upstream_result(self):
        bad = result_payload()
        bad['models'] = bad['models'][:2]
        with self.assertRaises(HTTPException) as caught:
            self.call(lambda *args, **kwargs: SimpleNamespace(status_code=200, json=lambda: bad))
        self.assertEqual(caught.exception.status_code, 502)

    def test_rejects_non_object_upstream_json(self):
        with self.assertRaises(HTTPException) as caught:
            self.call(lambda *args, **kwargs: SimpleNamespace(
                status_code=200, json=lambda: ['unexpected', 'array']))
        self.assertEqual(caught.exception.status_code, 502)

    def test_input_length_is_bounded(self):
        with self.assertRaises(Exception):
            main.DGAPredictRequest(input='a' * 2049)

    def test_http_route_validates_and_proxies_json(self):
        with patch.object(main, '_account_identity', AsyncMock(return_value={'user': {'capabilities': ['detection.url']}})), patch.object(main.settings, 'dga_api_base', 'http://127.0.0.1:18023'), \
                patch.object(main.settings, 'dga_timeout_seconds', 120), \
                patch('main.requests.post', return_value=SimpleNamespace(
                    status_code=200, json=lambda: result_payload(0))):
            client = TestClient(main.app)
            response = client.post('/dga/predict', json={'input': 'example.com'})
            invalid = client.post('/dga/predict', json={'input': 'x' * 2049})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['label'], 'safe')
        self.assertEqual(invalid.status_code, 422)


if __name__ == '__main__':
    unittest.main()
