# usg-dns-api

`usg-dns-api` is a program that exposes an API for managing DNS records on Ubiquiti routers. It interacts with the Unifi Controller and builds a _hosts_ file based on the following:

- Static IP addresses configured by the router administrator.
- DNS records defined via the API.

Reverse records are also automatically generated.

## Installation

1. Download the `.deb` file from the GitHub releases using `curl`:

   ```shell
   curl -L https://github.com/rclsilver-org/usg-dns-api/releases/download/<version>/usg-dns-api_<version>_mips.deb -o usg-dns-api_mips.deb
   ```

2. Install the `.deb` package:

   ```shell
   sudo dpkg -i usg-dns-api_mips.deb
   ```

3. Edit the configuration file located at `/etc/usg-dns-api/usg-dns-api.yaml` to suit your environment.

4. Generate a token for API access:

   ```shell
   sudo usg-dns-api generate-token
   ```

5. Enable the service to start at boot:

   ```shell
   sudo update-rc.d usg-dns-api defaults
   ```

6. Start the service:
   ```shell
   sudo /etc/init.d/usg-dns-api start
   ```

## Configuration

The configuration file is a list of key/value pairs. Every setting may also be
read from the environment by starting the program with `-c ""` and setting
`CONFIGURATION_FROM=env:CFG`, each key being then prefixed with `CFG_`.

| Key | Required | Default | Description |
| --- | --- | --- | --- |
| `HTTP_LISTEN_HOST` | no | `localhost` | Address the API listens on. |
| `HTTP_LISTEN_PORT` | no | `8080` | Port the API listens on. |
| `UNIFI_URL` | yes | | Base URL of the controller, without a trailing slash. |
| `UNIFI_SITE` | yes | | Site name, usually `default`. |
| `UNIFI_API_KEY` | no | | API key authenticating against UniFi OS. |
| `UNIFI_USERNAME` | only without an API key | | Controller account. |
| `UNIFI_PASSWORD` | only without an API key | | Password of that account. |
| `UNIFI_INSECURE` | no | `false` | Skip the TLS certificate verification. |
| `HOSTS_FILE` | no | `/config/user-data/hosts` | Generated hosts file. |
| `DB_PATH` | no | `/config/user-data/usg-dns-api.db` | Database file. |
| `BAN_IPSET` | no | | Gateway set the ban rule drops (see [Temporary bans](#temporary-bans)). Empty disables bans. |
| `BAN_IPSET_BIN` | no | `/sbin/ipset` | The `ipset` command. |
| `BAN_DURATIONS` | no | `1h,24h,7d` | Ban duration by offence over the last 30 days; the last one applies beyond. |
| `BAN_MAX_ACTIVE` | no | `1000` | Cap on simultaneous bans, a fuse against a detection gone wrong (`0` for none). |

The last two defaults are the ones baked into the `.deb` package; a local build
writes `hosts` and `usg-dns-api.db` in the current directory instead.

### Authenticating against the controller

Two modes are supported, and the API prefix is selected accordingly.

**API key** — the recommended mode for a UniFi OS console (UDM, UNVR, Cloud Key
Gen2+, UniFi OS Server). Create the key from the UniFi OS interface, under
`Settings > Integrations`, then configure:

```yaml
- key: UNIFI_URL
  value: https://unifi.example.com
- key: UNIFI_API_KEY
  value: your-api-key
```

Each request then carries an `X-API-KEY` header: no session is opened, and
`UNIFI_USERNAME` and `UNIFI_PASSWORD` are ignored.

**Username and password** — kept for the standalone network application:

```yaml
- key: UNIFI_USERNAME
  value: usg-dns-api
- key: UNIFI_PASSWORD
  value: s3cr3t
```

The login is attempted on `/api/auth/login`, which UniFi OS serves, before
falling back to `/api/login` of a standalone controller.

### Self-signed certificate

Controllers ship with a self-signed certificate, which the HTTP client rejects
with a `x509: certificate is valid for ...` error. Skip the verification with:

```yaml
- key: UNIFI_INSECURE
  value: "true"
```

A warning is logged at startup whenever the verification is disabled.

## Persistent dnsmasq Configuration

To configure `dnsmasq` persistently on Ubiquiti routers, edit the `config.gateway.json` file and add the following configuration:

```json
{
  "service": {
    "forwarding": {
      "options": [
        "server=8.8.8.8",
        "server=8.8.4.4",
        "all-servers",
        "no-hosts",
        "addn-hosts=/config/user-data/hosts",
        "domain-needed",
        "bogus-priv",
        "expand-hosts",
        "domain=local.example.com",
        "local=/local.example.com/"
      ]
    }
  }
}
```

## API Usage Examples

- **List all DNS records**:

  ```shell
  curl -i -H "Authorization: <master-token>" http://<router>:8080/records
  ```

- **Add a DNS record**:

  ```shell
  curl -i -H "Authorization: <master-token>" -X POST http://<router>:8080/records -d '{"name": "foo", "target": "127.0.0.1"}'
  ```

- **Update a DNS record**:

  ```shell
  curl -i -H "Authorization: <master-token>" -X PUT http://<router>:8080/records/<id> -d '{"name": "foo", "target": "127.0.0.1"}'
  ```

- **Delete a DNS record**:
  ```shell
  curl -i -H "Authorization: <master-token>" -X DELETE http://<router>:8080/records/<id>
  ```

This API allows you to easily manage DNS records through a simple HTTP interface with the token-based authentication for secure access.

## Temporary bans

Besides DNS records, the API can ban IP addresses at the gateway for a while: the
addresses are dropped by a firewall rule, and lifted when their time is up.

### How it works

The **firewall rule and its set are created in the UniFi controller**, which persists
them across provisioning and reboots:

1. an *IPv4 Address/Subnet* group (for instance `traefik-bans`) holding a single
   placeholder address, `192.0.2.1` (a documentation address: the controller refuses
   an empty group);
2. an *Internet In* rule, before the predefined ones, dropping that group as source.

On the gateway the group is an ipset named after its controller ID (a 24-character
hexadecimal string, see `show configuration commands | grep address-group`). Set
`BAN_IPSET` to that name.

The API then only **adds and removes members** with `ipset`: a ban applies
immediately, without any provisioning. A provisioning that does not change the group
itself leaves the members alone (verified on a USG-Pro-4, firmware 4.4.57). Every 30
seconds the API lifts the expired bans and puts back any active ban missing from the
set — after a reboot of the gateway, for instance. It never touches a member it did
not ban, the placeholder included.

The set the controller creates has no timeout of its own: the expiry is the API's.

### Rules

- **Escalation**: the first ban of an address lasts the first `BAN_DURATIONS` value,
  a repeat within 30 days the second, and so on. An alert repeated while the address
  is already banned keeps the ban as it is.
- **Never banned**: private, loopback, link-local, carrier-grade NAT, multicast and
  documentation addresses, and everything on the allowlist. Adding an allowlist
  entry lifts the active bans it covers.
- **History**: lifted bans are kept 90 days.

### Endpoints

All of them require the master token, as `Authorization: <token>` or
`Authorization: Bearer <token>`.

| Method and path | Effect |
| --- | --- |
| `GET /bans` | Active bans; `?all=true` adds the lifted ones. |
| `POST /bans` | Manual ban: `{"ip", "reason", "duration"}` (`duration` such as `6h` or `7d`, empty to follow the escalation). |
| `PUT /bans/{ip}` | Extend an active ban to `{"duration"}` from now. |
| `DELETE /bans/{ip}` | Lift an active ban. |
| `GET /allowlist`, `POST /allowlist`, `DELETE /allowlist/{id}` | Manage the allowlist: `{"cidr", "comment"}`. |
| `POST /webhooks/alertmanager` | Alertmanager webhook: bans the `ClientHost` label of every firing alert. Resolved alerts change nothing. |

Which alerts lead to a ban is decided by the Alertmanager route sending them here:

```yaml
receivers:
  - name: ban
    webhook_configs:
      - url: http://192.168.0.1:4040/webhooks/alertmanager
        send_resolved: false
        http_config:
          authorization:
            credentials: <master-token>
```

### Console

`GET /ui` serves a small page listing the bans (address, reason, offence, dates) with
buttons to lift, extend or add a ban, and to manage the allowlist. The page holds no
data and sends no token: it only works behind a reverse proxy that adds the
`Authorization` header (and authenticates the user).

### Metrics

`GET /metrics` serves Prometheus metrics, without the token (counters only; the API
listens on the LAN):

| Metric | Meaning |
| --- | --- |
| `usg_dns_api_bans_active` | Addresses currently banned. |
| `usg_dns_api_bans_created_total{source,rule}` | Bans created, by source (`alertmanager`, `manual`) and triggering alert. |
| `usg_dns_api_bans_lifted_total{by}` | Bans lifted: `expired`, `manual`, `allowlist`. |
| `usg_dns_api_bans_refused_total{reason}` | Ban requests refused: `not_bannable`, `allowlisted`, `too_many`. |
| `usg_dns_api_ipset_errors_total{op}` | Failed `add`, `del` or `list` on the gateway set. |
| `usg_dns_api_reconcile_repairs_total{action}` | Members the reconciliation had to put back (`added`) or take out (`removed`). |
| `usg_dns_api_reconcile_last_success_timestamp_seconds` | Last successful reconciliation: stale means the gateway set is no longer watched. |
| `usg_dns_api_allowlist_entries` | Allowlist size. |

Plus the Go runtime and process metrics.
