# acme-app

Internal billing service: turns order lines into invoices.

- `acme/invoice.py`: line totals, subtotal, tax, total
- `acme/render.py`: the plain-text invoice that goes to the customer

Money rule: every line and the tax are rounded to the cent, half a cent goes
up. A line of 2.675 is 2.68, not 2.67.

Run the tests with `make test`. No dependencies outside the standard library.

TODO: customers report totals that are one cent too low.
