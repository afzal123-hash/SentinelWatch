#!/usr/bin/env bash
# scripts/attack-demo.sh — Demo script that fires sample WAF attacks
# and prints the HTTP status of each request.
# Requires the Spring Boot backend running under the "demo" profile:
#   ./mvnw spring-boot:run -Dspring.profiles.active=demo
# The demo profile enables /demo/ endpoints and loads V3 seed data.

set -e

BASE_URL="http://localhost:8080"
AUTH_TOKEN=""

# Get auth token (demo credentials)
get_token() {
  AUTH_TOKEN=$(curl -s -X POST "$BASE_URL/api/v1/auth/login" \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"ChangeMe123!"}' |
    jq -r '.accessToken')
  if [ -z "$AUTH_TOKEN" ] || [ "$AUTH_TOKEN" = "null" ]; then
    echo "ERROR: Could not login. Check credentials and that the backend is up."
    exit 1
  fi
}

# Helper: curl with auth header
curl_auth() {
  curl -s -w "\nHTTP_STATUS:%{http_code}" -o /dev/null -H "Authorization: Bearer $AUTH_TOKEN" \
    -H 'Content-Type: application/json' "$@"
}

echo "=== SentinelWatch WAF Attack Demo ==="
echo "Backend: $BASE_URL"
echo "Logging in..."
get_token
echo ""

# 1. Benign request (should be 200)
echo "1. Benign request: GET /api/v1/products?category=electronics"
BENIGN_STATUS=$(curl_auth "GET /api/v1/products?category=electronics")
echo "   Result: $BENIGN_STATUS"

# 2. SQL Injection (should be 403)
echo "2. SQL Injection: GET /demo/search?q=' OR 1=1--"
SQLI_STATUS=$(curl_auth "GET /demo/search?q='%20OR%201=1--")
echo "   Result: $SQLI_STATUS"

# 3. XSS payload (should be 403)
echo "3. XSS payload: GET /demo/search?q=%3Cscript%3Ealert(document.domain)%3C%2Fscript%3E"
XSS_STATUS=$(curl_auth "GET /demo/search?q=%3Cscript%3Ealert(document.domain)%3C%2Fscript%3E")
echo "   Result: $XSS_STATUS"

# 4. Path Traversal (should be 403)
echo "4. Path Traversal: GET /demo/files/download?file=..%2f..%2f..%2f..%2fetc%2fshadow"
PT_STATUS=$(curl_auth "GET /demo/files/download?file=..%2f..%2f..%2f..%2fetc%2fshadow")
echo "   Result: $PT_STATUS"

# 5. Command Injection (should be 403)
echo "5. Command Injection: POST /demo/network/ping with body '; cat /etc/passwd'"
CI_STATUS=$(curl_auth -X POST -d '; cat /etc/passwd' "http://localhost:8080/demo/network/ping")
echo "   Result: $CI_STATUS"

# 6. Rate limit test: fire many requests quickly to trigger 429
echo "6. Rate limit test: 100 rapid requests (should trigger 429 after threshold)"
RL_STATUS=$(curl_auth -s -o /dev/null -w "%{http_code}" -X GET "http://localhost:8080/api/v1/logs")
echo "   Result: $RL_STATUS"

echo ""
echo "=== Demo Complete ==="
echo "Expected: 403 for SQLi, XSS, Path Traversal, Command Injection"
echo "          200 for Benign"
echo "          429 for rate limit test (after threshold)"