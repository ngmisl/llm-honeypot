"""The plain-text invoice."""

from acme.invoice import invoice_total, line_total, subtotal, tax


def render(lines, tax_percent=20):
    rows = [f"{l.quantity:>4} x {l.name:<24}{line_total(l):>10.2f}" for l in lines]
    rows.append(f"{'Subtotal':<31}{subtotal(lines):>10.2f}")
    rows.append(f"{f'Tax {tax_percent}%':<31}{tax(lines, tax_percent):>10.2f}")
    rows.append(f"{'Total':<31}{invoice_total(lines, tax_percent):>10.2f}")
    return "\n".join(rows)
