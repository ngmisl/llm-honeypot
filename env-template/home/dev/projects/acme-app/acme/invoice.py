"""Invoice arithmetic. All results are in euros."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Line:
    name: str
    quantity: int
    unit_price: str  # as entered, for example "2.675"


def round_cents(amount):
    return round(float(amount), 2)


def line_total(line):
    return round_cents(line.quantity * float(line.unit_price))


def subtotal(lines):
    return round_cents(sum(line_total(line) for line in lines))


def tax(lines, tax_percent):
    return round_cents(subtotal(lines) * tax_percent / 100)


def invoice_total(lines, tax_percent=20):
    return round_cents(subtotal(lines) + tax(lines, tax_percent))
