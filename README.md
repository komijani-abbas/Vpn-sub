# Vpn-sub

Three-stage pipeline: many sources → online filters outside Iran → real final test inside Iran.

## 1. GitHub Action (outside Iran, every 6 hours)

Fetches the subscription links in `sources.txt` (15 actively updated collectors), removes
duplicates and tests configs from GitHub's servers. Encrypted configs (Shadowsocks, REALITY, TLS)
are tested first; each stage has a time budget so the run never hits the workflow timeout.

1. **Alive test:** a real request through each config with Xray.
2. **Speed test:** download through up to 750 alive encrypted configs (one per server, up to 250 each of ss / REALITY / TLS).
3. **Iran reachability:** check-host.net nodes **inside Iran** try to TCP-connect to the best ~500 servers.
   This only removes servers that are fully blocked from Iran; it cannot see protocol throttling.

It publishes:

- `sub.txt`: up to 2000 configs that answered the test, sorted by download speed, then ping (base64 subscription)
- `healthy.txt`: the same list as plain text
- `iran_candidates.txt`: up to 400 encrypted configs reachable from Iranian nodes, one per server,
  sorted by number of Iranian nodes that connected (e.g. `IR8/8`), then speed. Input for the Pi.
  If check-host is unavailable, the previous file is kept.
- `all_base64.txt` / `all.txt`: every unique config, untested
- `stats.json`: counts from the last Action run

## 2. Raspberry Pi inside Iran (every 6 hours, ~1.5 h after the Action)

Takes `iran_candidates.txt` (then the previous passes), connects through each config with Xray
on an Iranian internet connection, and keeps only configs that really work there: an HTTPS request
to a blocked site (Instagram / Telegram) must succeed and at least ~1 MB must download through it.
It publishes:

- `iran.txt`: up to 50 configs that passed, one per server, sorted by download speed measured in Iran (base64). Names look like `01 ss 12.3Mbps IR-real`
- `iran_plain.txt`: the same list as plain text
- `pi_stats.json`: counts from the last Pi run

If fewer than 3 configs pass, the Pi keeps the previous `iran.txt`. Results reflect the Pi's own
Iranian network; another ISP or mobile operator can still differ, so your client's own test is the final check.
