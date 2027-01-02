import unittest

from validate_marketplace_links import invalid_utm_values


class MarketplaceLinkValidation(unittest.TestCase):
    def test_rejects_literal_grave_accent_in_utm_value(self):
        markup = '<a href="https://example.test/page?utm_content=certview`">link</a>'
        self.assertEqual(1, len(invalid_utm_values(markup)))

    def test_rejects_percent_encoded_grave_accent_in_utm_value(self):
        markup = '<a href="https://example.test/page?utm_content=certview%60">link</a>'
        self.assertEqual(1, len(invalid_utm_values(markup)))

    def test_accepts_healthy_utm_values_after_html_decoding(self):
        markup = (
            '<a href="https://example.test/page?utm_source=jetbrains-marketplace&amp;'
            'utm_medium=listing&amp;utm_content=certview-jetbrains-product">link</a>'
        )
        self.assertEqual([], invalid_utm_values(markup))

    def test_accepts_normal_links_without_utm_parameters(self):
        markup = '<a href="https://example.test/docs?section=certview%60">link</a>'
        self.assertEqual([], invalid_utm_values(markup))


if __name__ == "__main__":
    unittest.main()
