# Vpn-sub

Every 4 hours a GitHub Action fetches the subscription links in `sources.txt`,
removes duplicates, tests each config and publishes the result.

- `sub.txt`: only configs that answered the test, sorted by real download speed (Mbps), then by ping (base64 subscription)
- `iran.txt`: up to 50 filter-resistant configs (REALITY first, then TLS over CDN), one per server, sorted by speed
- `all_base64.txt`: every unique config, untested
- `stats.json`: counts from the last run

The test runs from GitHub's servers outside Iran, so a config that passes here
may still be blocked inside Iran. Your client's own ping is the final check.
