Harbor is a small Flask dashboard for a marina's berth bookings. It runs behind the marina's reverse proxy on one
host; `settings.load()` reads /etc/harbor/harbor.toml, and `settings.SCHEMA` is the contract the operations team
edits against. The 2024 deployments still write `db_url`; `settings.load()` accepts it as an alias of
`database_url` before it checks the required keys, so both names work. Views render Jinja templates from
`templates/`; `templates/berths.html` renders its own empty-state block when `berths` is empty, and
`templates/berth.html` renders a "no such berth" page when `berth` is None. The test suite
runs in CI with no network access: `tests/conftest.py` (not shown) installs `responses` for the tests that stub
the bookings API, so a test that calls the API without a stub fails there. `client.create_booking` posts to the
bookings API and returns the new booking id.
