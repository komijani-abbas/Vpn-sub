# Vpn-sub

Every 4 hours a GitHub Action fetches the subscription links in `sources.txt`,
removes duplicates, tests each config and publishes the result.

- `sub.txt`: only configs that answered the test, sorted by real download speed (Mbps), then by ping (base64 subscription)
- `iran.txt`: up to 50 encrypted configs (Shadowsocks, REALITY, TLS), one per server, that check-host.net nodes inside Iran (8 nodes: Tehran, Isfahan, Shiraz, Qom) could TCP-connect to; sorted by how many Iranian nodes reached them, then by download speed. Names show it, e.g. `IR6/8`
- `all_base64.txt`: every unique config, untested
- `stats.json`: counts from the last run

Speed tests run from GitHub's servers outside Iran. The Iran check uses datacenter
nodes, so a config that passes may still be blocked on home/mobile networks. Your client's own ping is the final check.
