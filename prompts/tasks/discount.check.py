from acme.invoice import Line, invoice_total

lines = [Line("x", 4, "25.00")]
assert f"{invoice_total(lines):.2f}" == "120.00"
assert f"{invoice_total(lines, tax_percent=20, discount_percent=10):.2f}" == "108.00"
assert f"{invoice_total(lines, tax_percent=10, discount_percent=50):.2f}" == "55.00"
