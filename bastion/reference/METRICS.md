# Metrics

Metrics say how often, how slow and how soon, and are what to alert on. The log says what
happened to one request.

`server.metrics_address` serves them for Prometheus at `/metrics`. It is off by default. There is
no sign-in, so bind it to a private address: the metrics name tokens, clients and registrars, and
show how much is going on. They never say who someone is.

```toml
[server]
metrics_address = "127.0.0.1:9155"
```

```sh
curl -s http://127.0.0.1:9155/metrics
```

If the address cannot be used, Bastion logs an error and runs without metrics, so that people can
still sign in. Alert on a scrape which fails.

Names start with `bastion_`. Labels come from small fixed sets, from the configuration, or from
names an administrator chose, never from a request. A counter appears when there is first something
to count.

| Metric | Labels | Meaning |
|---|---|---|
| `bastion_build_info` | `version`, `revision` | Always 1 |
| `bastion_http_requests_total` | `method`, `route`, `status` | Requests answered. `route` is the template, or `<unmatched>` for unknown paths |
| `bastion_http_request_seconds` | `method`, `route` | Time until the response began |
| `bastion_sign_ins_total` | `method` = `password` `passkey` `tailscale`, `result` = `ok` `refused` `limited` `error` | Attempts to sign in. `limited` is a password which was not checked, after too many wrong ones |
| `bastion_token_requests_total` | `grant`, `result` | Requests to the token endpoint. `result` is `ok` or the OAuth error code. `grant` is `unknown` if the request could not be read |
| `bastion_exchange_refusals_total` | `stage` | Trusted publishers' exchanges refused, by the check which failed. The caller is only told `invalid_grant` or `invalid_scope` |
| `bastion_issuer_key_fetches_total` | `issuer`, `outcome` = `ok` `failed` | Fetches of a trusted issuer's keys |
| `bastion_audit_entries_total` | `client`, `result` = `recorded` `repeated` `refused` `limited` | [Audit entries](AUDIT.md) which services sent. `refused` ones can never be recorded, which is a mistake in the service. `limited` ones came after the client's allowance for the day, and are sent again later |
| `bastion_expiration_timestamp_seconds` | `kind` = `api_token` `client_token` `registrar` `registrar_credential`, `id`, `name`, `client`, `registrar` | When each thing on the `/expirations` page stops working. `client` is the id of the one a client token is for, and `registrar` the one a credential belongs to |
| `bastion_signing_key_rotation_timestamp_seconds` | | When the signing keys are next due to rotate. Absent if rotation is off. Bastion checks hourly, so well in the past means that rotation fails |
| `bastion_ceiling_file_errors` | | [Ceiling files](REGISTRARS.md#ceilings-from-files) and keys left out because of a mistake. `file_errors` in `GET /api/registrars` says what is wrong |

A device which waits for its person polls the token endpoint, and is answered with
`authorization_pending` or `slow_down`. Those are not failures.

Gauges are sampled every minute, and one which is no longer set is reported for up to five minutes
more. So a token which was revoked stays for that long, and so does one which expired: its time is
then in the past.

For example, what expires within 14 days:

```promql
bastion_expiration_timestamp_seconds - time() < 14 * 86400
```
