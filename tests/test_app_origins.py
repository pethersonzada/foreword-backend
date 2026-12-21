import unittest
from app_origins import app_origins

class OriginTests(unittest.TestCase):
    def test_legacy_preserved(self):
        self.assertEqual(app_origins("https://ai-video-creator-pearl.vercel.app"),
                         ["https://ai-video-creator-pearl.vercel.app", "https://foreword.vercel.app"])

    def test_no_implicit_wildcard(self):
        self.assertEqual(app_origins("https://example.com"), ["https://example.com"])
        self.assertEqual(app_origins(""), [])

    def test_no_duplicates(self):
        self.assertEqual(app_origins("https://foreword.vercel.app https://foreword.vercel.app"),
                         ["https://foreword.vercel.app"])

if __name__ == "__main__":
    unittest.main()
