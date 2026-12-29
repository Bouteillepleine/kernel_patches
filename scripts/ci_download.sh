# Sourced by verify-patches-oneplus.yml.
# dl URL FILE: prints the HTTP code, 000 if the transfer broke. Retries 429, 5xx
# and broken transfers, and waits as long as Retry-After asks. All downloads of
# one step share DL_BUDGET seconds of retries.
DL_END=$((SECONDS + ${DL_BUDGET:-600}))
dl() {
  local left=$((DL_END - SECONDS)) code
  [ "$left" -gt 0 ] || left=1  # 0 means no limit to curl
  code=$(curl -sL --connect-timeout 20 --max-time 60 --retry 8 --retry-all-errors \
    --retry-max-time "$left" -w '%{http_code}' -o "$2" "$1") || code=000
  echo "$code"
}
