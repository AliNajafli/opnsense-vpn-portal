#!/bin/sh
# Run once from the portal host to confirm the API endpoints on your OPNsense version.
# usage: OPN_URL=https://fw KEY=... SECRET=... ./probe_api.sh
: "${OPN_URL:?}" "${KEY:?}" "${SECRET:?}"
c() { printf '\n### %s\n' "$1"; curl -sk -u "$KEY:$SECRET" "$OPN_URL$1" | head -c 1500; echo; }
c /api/openvpn/export/providers
c /api/openvpn/export/templates
c /api/openvpn/service/search_sessions
c /api/auth/user/search
printf '\nFor accounts: curl -sk -u KEY:SECRET %s/api/openvpn/export/accounts/<vpnid>\n' "$OPN_URL"
curl -sk -u "$KEY:$SECRET" "$OPN_URL/api/openvpn/export/accounts/${VPNID:-1}" | head -c 1500; echo
