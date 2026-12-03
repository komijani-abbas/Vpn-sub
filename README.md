# Vpn-sub

Every 4 hours a GitHub Action fetches the subscription links in `sources.txt`,
removes duplicates, tests each config and publishes the result.

- `sub.txt`: only configs that answered the test, sorted by real download speed (Mbps), then by ping (base64 subscription)
- `iran.txt`: 50 fastest encrypted configs (Shadowsocks, REALITY, TLS; at least 15 REALITY kept as backup), one per server, sorted by download speed
- `all_base64.txt`: every unique config, untested
- `stats.json`: counts from the last run

The test runs from GitHub's servers outside Iran, so a config that passes here
may still be blocked inside Iran. Your client's own ping is the final check.
