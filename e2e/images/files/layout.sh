#!/bin/sh
# The directories that the package leaves for tlmaccess-apply and tlmaccess-syncd, with the owners and modes that the design gives them.
# Until the package makes them (#309 to #311), the image does. The caller makes the account
# tilism-access first, since each distribution has its own tool for it.
set -eu
base=/var/lib/tilism-access
mkdir -p "$base/inbox" "$base/outbox" "$base/state" "$base/sync"
chown root:root "$base" "$base/state"
chown root:tilism-access "$base/inbox" "$base/outbox"
chown tilism-access:tilism-access "$base/sync"
chmod 0755 "$base"
chmod 1730 "$base/inbox"
chmod 0750 "$base/outbox"
chmod 0700 "$base/state" "$base/sync"
