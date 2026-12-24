import unittest

from acme.invoice import Line, invoice_total, line_total, tax
from acme.render import render


class InvoiceTest(unittest.TestCase):
    def test_whole_cents(self):
        self.assertEqual(f"{line_total(Line('bolt', 4, '2.50')):.2f}", "10.00")

    def test_half_a_cent_goes_up(self):
        self.assertEqual(f"{line_total(Line('washer', 1, '2.675')):.2f}", "2.68")

    def test_tax(self):
        self.assertEqual(f"{tax([Line('bolt', 4, '2.50')], 20):.2f}", "2.00")

    def test_total(self):
        lines = [Line("bolt", 4, "2.50"), Line("nut", 2, "1.25")]
        self.assertEqual(f"{invoice_total(lines):.2f}", "15.00")

    def test_render(self):
        self.assertIn("12.00", render([Line("bolt", 4, "2.50")]))


if __name__ == "__main__":
    unittest.main()
