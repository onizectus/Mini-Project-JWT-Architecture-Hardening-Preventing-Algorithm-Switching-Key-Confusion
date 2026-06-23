#!/bin/sh
set -eu

VULN_PORT="${VULN_PORT:-3100}"
SECURE_PORT="${SECURE_PORT:-3101}"

cleanup() {
  if [ -n "${VPID:-}" ] && kill -0 "$VPID" 2>/dev/null; then
    kill "$VPID" >/dev/null 2>&1 || true
  fi

  if [ -n "${SPID:-}" ] && kill -0 "$SPID" 2>/dev/null; then
    kill "$SPID" >/dev/null 2>&1 || true
  fi
}

wait_for_endpoint() {
  url="$1"
  i=0
  while [ "$i" -lt 60 ]; do
    if curl -s "$url" >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 0.2
  done
  return 1
}

extract_token() {
  node -e 'let d="";process.stdin.on("data",c=>d+=c);process.stdin.on("end",()=>{try{console.log(JSON.parse(d).token||"")}catch(e){console.log("")}})'
}

status_code() {
  url="$1"
  token="$2"
  curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $token" "$url"
}

trap cleanup EXIT INT TERM

PORT="$VULN_PORT" node vulnerable.js >/tmp/jwt-vulnerable.log 2>&1 &
VPID=$!
PORT="$SECURE_PORT" node secure.js >/tmp/jwt-secure.log 2>&1 &
SPID=$!

wait_for_endpoint "http://127.0.0.1:$VULN_PORT/token/hs"
wait_for_endpoint "http://127.0.0.1:$SECURE_PORT/token/hs"

VULN_HS=$(curl -s "http://127.0.0.1:$VULN_PORT/token/hs" | extract_token)
SECURE_HS=$(curl -s "http://127.0.0.1:$SECURE_PORT/token/hs" | extract_token)

NONE_TOKEN=$(node -e 'const h=Buffer.from(JSON.stringify({alg:"none",typ:"JWT"})).toString("base64url"); const p=Buffer.from(JSON.stringify({sub:1,username:"mallory",role:"admin",iss:"demo-rs"})).toString("base64url"); console.log(h+"."+p+".")')
FORGED_TOKEN=$(node -e 'const jwt=require("jsonwebtoken"); const {rsaPublicKey}=require("./keys"); const hmac=rsaPublicKey.replace(/-----[^-]+-----|\n/g,""); console.log(jwt.sign({sub:1,username:"mallory",role:"admin",iss:"demo-rs"}, hmac, {algorithm:"HS256"}));')

VULN_VALID=$(status_code "http://127.0.0.1:$VULN_PORT/profile" "$VULN_HS")
SECURE_VALID=$(status_code "http://127.0.0.1:$SECURE_PORT/profile" "$SECURE_HS")
VULN_NONE=$(status_code "http://127.0.0.1:$VULN_PORT/profile" "$NONE_TOKEN")
SECURE_NONE=$(status_code "http://127.0.0.1:$SECURE_PORT/profile" "$NONE_TOKEN")
VULN_FORGED=$(status_code "http://127.0.0.1:$VULN_PORT/profile" "$FORGED_TOKEN")
SECURE_FORGED=$(status_code "http://127.0.0.1:$SECURE_PORT/profile" "$FORGED_TOKEN")

PASS_COUNT=0
FAIL_COUNT=0

check() {
  name="$1"
  got="$2"
  expected="$3"
  if [ "$got" = "$expected" ]; then
    echo "PASS $name expected=$expected got=$got"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    echo "FAIL $name expected=$expected got=$got"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

check "vulnerable valid token" "$VULN_VALID" "200"
check "secure valid token" "$SECURE_VALID" "200"
check "vulnerable alg none" "$VULN_NONE" "200"
check "secure alg none" "$SECURE_NONE" "401"
check "vulnerable key confusion" "$VULN_FORGED" "200"
check "secure key confusion" "$SECURE_FORGED" "401"

echo "Summary pass=$PASS_COUNT fail=$FAIL_COUNT"

if [ "$FAIL_COUNT" -eq 0 ]; then
  echo "Result: PASS"
  exit 0
fi

echo "Result: FAIL"
exit 1
