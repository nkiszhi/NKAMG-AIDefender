import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from service import normalize_input


class NormalizeInputTests(unittest.TestCase):
    def test_domain_and_url_normalize_to_same_host(self):
        self.assertEqual(normalize_input(' Example.COM. '), 'example.com')
        self.assertEqual(normalize_input('https://EXAMPLE.com:443/a?b=1#c'), 'example.com')

    def test_idn_is_converted_to_ascii(self):
        self.assertTrue(normalize_input('https://例子.测试').startswith('xn--'))

    def test_rejects_unsupported_and_ambiguous_inputs(self):
        for value in ('', 'localhost', '127.0.0.1', 'http://[::1]', 'ftp://example.com',
                      'https://user@example.com', 'https://example.com:99999', 'a_b.example.com',
                      'example.com bad.test', 'https://-bad.example'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_input(value)


if __name__ == '__main__':
    unittest.main()
