# Vpn-sub

Every 2 hours a GitHub Action fetches the subscription links in `sources.txt`,
removes duplicates, tests each config from GitHub's servers (outside Iran) and publishes:

- `sub.txt`: only configs that answered the test, sorted by real download speed (Mbps), then by ping (base64 subscription)
- `healthy.txt`: the same list as plain text
- `all_base64.txt` / `all.txt`: every unique config, untested
- `stats.json`: counts from the last Action run

Every 2 hours a Raspberry Pi **inside Iran** takes the encrypted configs (Shadowsocks, REALITY, TLS)
from `healthy.txt`, connects through each one with Xray on an Iranian internet connection, and keeps
only configs that really work there: an HTTPS request to a blocked site (Instagram / Telegram) must
succeed and at least ~1 MB must download through the config. It publishes:

- `iran.txt`: up to 50 configs that passed, one per server, sorted by download speed measured in Iran (base64). Names look like `01 ss 12.3Mbps IR-real`
- `iran_plain.txt`: the same list as plain text
- `pi_stats.json`: counts from the last Pi run

If fewer than 3 configs pass, the Pi keeps the previous `iran.txt`. Results reflect the Pi's own
Iranian network; another ISP or mobile operator can still differ, so your client's own test is the final check.
