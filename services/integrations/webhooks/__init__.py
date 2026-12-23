"""INTG-09 part D: the inbound webhook path. `verify` checks a delivery's signature against the connection's secret,
`parse` takes the hint (ids only) out of its body, `service` holds the switches, the counters, the queue and the
dispatch job. The route is `routes/integration_webhooks.py`. The path ships switched off (K32 a)."""
