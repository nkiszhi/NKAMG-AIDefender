"""Smoke-test an already running local DGA container (no URL fetches)."""
import concurrent.futures
import json
import os
import unittest
import urllib.error
import urllib.request

BASE = os.environ.get('DGA_TEST_URL', 'http://127.0.0.1:18023')


def predict(value):
    request = urllib.request.Request(
        BASE + '/v1/predict', data=json.dumps({'input': value}).encode(),
        headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as response:
        return response.code, json.load(response)


class ContainerTests(unittest.TestCase):
    def test_health(self):
        for path in ('/healthz', '/readyz'):
            with urllib.request.urlopen(BASE + path, timeout=5) as response:
                body = json.load(response)
                self.assertTrue(body['ready'])
                self.assertEqual(body['model_count'], 10)
                self.assertIn('queue_depth', body)
                self.assertIn('active', body)

    def test_predictions(self):
        cases = (
            ('https://www.google.com:443/path?private=dga-test-marker#frag', 'www.google.com', 'google.com'),
            ('baidu.com', 'baidu.com', 'baidu.com'),
            ('qzxvbnmasdfghjkl12345.com', 'qzxvbnmasdfghjkl12345.com', 'qzxvbnmasdfghjkl12345.com'),
            ('https://\u4f8b\u5b50.\u6d4b\u8bd5', 'xn--fsqu00a.xn--0zwm56d', 'xn--fsqu00a.xn--0zwm56d'),
            ('https://a.example.co.uk/path', 'a.example.co.uk', 'example.co.uk'),
        )
        for value, host, domain in cases:
            with self.subTest(host=host):
                status, body = predict(value)
                self.assertEqual(status, 200, body)
                self.assertEqual(body['hostname'], host)
                self.assertEqual(body['feature_domain'], domain)
                self.assertEqual(len(body['models']), 10)
                self.assertEqual(len({row['name'] for row in body['models']}), 10)
                self.assertIn(body['verdict'], (0, 1, 2))
                self.assertGreaterEqual(body['queue_wait_ms'], 0)
                print('prediction:', host, body['label'], body['duration_ms'], 'ms')

    def test_invalid_input(self):
        for value in ('', '127.0.0.1', 'ftp://example.com', 'https://user@example.com'):
            with self.subTest(value=value):
                self.assertEqual(predict(value)[0], 422)

    def test_concurrent_requests_wait_in_queue(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            requests = [pool.submit(predict, 'google.com') for _ in range(8)]
            # Health probes remain responsive while predictions are queued.
            with urllib.request.urlopen(BASE + '/healthz', timeout=5) as response:
                self.assertTrue(json.load(response)['ready'])
            responses = [request.result(timeout=30) for request in requests]
        statuses = [status for status, _ in responses]
        self.assertEqual(statuses, [200] * 8, statuses)
        self.assertTrue(any(body['queue_wait_ms'] > 100 for _, body in responses),
                        [body['queue_wait_ms'] for _, body in responses])
        print('queue wait ms:', sorted(body['queue_wait_ms'] for _, body in responses))


if __name__ == '__main__':
    unittest.main(verbosity=2)
