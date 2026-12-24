from acme.invoice import Line, invoice_total, line_total, tax

for quantity, price, want in [(3, "0.335", "1.01"), (1, "2.675", "2.68"), (1, "1.005", "1.01"), (4, "2.50", "10.00"), (1, "1.004", "1.00")]:
    assert f"{line_total(Line('x', quantity, price)):.2f}" == want, (quantity, price)
assert f"{tax([Line('x', 1, '0.50')], 5):.2f}" == "0.03"
assert f"{invoice_total([Line('x', 1, '2.675')], 0):.2f}" == "2.68"
