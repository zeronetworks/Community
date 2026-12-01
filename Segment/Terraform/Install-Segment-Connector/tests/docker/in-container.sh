#!/usr/bin/env bash
#
# Runs inside one Linux container. Started by tests/docker/run-docker-tests.sh,
# which mounts the project read-only at /repo and runs this file with bash.
#
# What it does:
#   1. Installs unzip and python3 when they are missing. The install script needs
#      one of them to unpack the installer zip, and python3 for the connection check.
#   2. Runs the rendered install and uninstall scripts (tests/build/<variant>/)
#      against the fake installer from the zip, then checks what happened.
#      Nothing contacts a real Zero Networks service.
#   3. Starts a local HTTPS test server on 127.0.0.1:8443 that serves the zip for
#      the installer_url variants (auth-protected, open and redirect paths).
#      It is stopped at the end.
#
# The scripts must run as root, so this runs as root inside the container.
# Each check clears the files left behind by the one before it.
#
# Exit code: 0 when every check passed, 1 otherwise.

set -u

REPO=/repo
BUILD=$REPO/tests/build
ZIP=$BUILD/segment-connector-linux-installer.zip

# Rendered variants this file expects (rendered by tests/run-offline-tests.sh).
# default: fresh install, env token. strict: verify_strict. reinstall: reinstall = true.
# download600: download_timeout = 600. enroll_fqdn / enroll_static / asset_force:
# enrollment options. token_file: token_source = file.
# url_header: installer_url with the token in the Authorization header.
# url_noheader: installer_url with no token header. url_redirect: installer_url
# that answers with a 302 (the token header is set).
VARIANTS="default strict reinstall download600 enroll_fqdn enroll_static asset_force token_file url_header url_noheader url_redirect"

# Paths the rendered scripts use (the core module defaults).
IDENTITY=/var/zeronetworks/.zn-internal/identity.json
LOGS_DIR=/var/zeronetworks/logs
STAGING=/opt/zn-segment-connector-setup
LOG_FILE=/var/log/zn-segment-connector-terraform.log

# Paths used only by these checks.
TOKEN_FILE=/root/zn-test-token        # written by the token_file checks
CALLS=/tmp/fake-calls                 # written by the fake installer
OUT=/tmp/case-output.txt              # stdout and stderr of the last script run
NOEXT_DIR=/tmp/no-extractor-bin       # a PATH with no unzip and no python
PY_ONLY_DIR=/tmp/python-only-bin     # a PATH with python3 and no curl, wget or unzip
SPY_DIR=/tmp/curl-spy-bin            # a PATH folder whose curl records its arguments
CURL_ARGV=/tmp/curl-argv.txt         # the arguments the curl spy recorded
SERVER_PY=/tmp/installer-server.py   # the local HTTPS test server
SERVER_LOG=/tmp/installer-server.log # one line per request: path, status, header flags
SERVER_ERR=/tmp/installer-server.err # the server's own stderr
CERT_FILE=/tmp/zn-test-cert.pem      # self-signed certificate for localhost
KEY_FILE=/tmp/zn-test-key.pem        # its private key
SERVER_PID=""

TOKEN="test-token-ABC123"
FILE_TOKEN="FILE-TOKEN-MUST-NOT-LEAK-987"
WRONG_TOKEN="wrong-token-XYZ-789"
TOKEN_B64=$(printf '%s' "$TOKEN" | base64 | tr -d '\n')
WRONG_B64=$(printf '%s' "$WRONG_TOKEN" | base64 | tr -d '\n')
BASH_BIN=$(command -v bash)

PASS=0
FAIL=0
CASE_FAILS=0
RC=0

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

# Prints a passing check.
pass() {
  PASS=$((PASS + 1))
  echo "    PASS  $1"
}

# Prints a failing check.
fail() {
  FAIL=$((FAIL + 1))
  echo "    FAIL  $1"
}

# Runs a command and records a pass or fail. $1 = description, the rest = command.
check() {
  local what=$1
  shift
  if "$@"; then
    pass "$what"
  else
    fail "$what"
  fi
}

# Starts a numbered group of checks.
begin_case() {
  CASE_FAILS=$FAIL
  echo
  echo "== $1"
}

# Ends a group. When a check failed, shows the end of the last script output.
end_case() {
  if [ "$FAIL" -gt "$CASE_FAILS" ] && [ -s "$OUT" ]; then
    echo "    --- last script output (end) ---"
    tail -n 40 "$OUT" | sed 's/^/    | /'
    echo "    --------------------------------"
  fi
}

# Succeeds when FILE contains TEXT anywhere. $1 = file, $2 = text.
has_text() { grep -qF -- "$2" "$1" 2>/dev/null; }

# Succeeds when FILE has a line that is exactly TEXT. $1 = file, $2 = text.
has_line() { grep -qxF -- "$2" "$1" 2>/dev/null; }

# Succeeds when FILE matches REGEX (case-insensitive). $1 = file, $2 = regex.
has_regex() { grep -qiE -- "$2" "$1" 2>/dev/null; }

# Succeeds when FILE does not contain TEXT (a missing file counts as not containing it).
lacks_text() { ! grep -qF -- "$2" "$1" 2>/dev/null; }

# Succeeds when PATH_TO_CHECK does not exist.
is_absent() { [ ! -e "$1" ]; }

# Prints how many installer calls were recorded.
calls_count() {
  local n
  n=$(grep -c '^CALL$' "$CALLS" 2>/dev/null)
  echo "${n:-0}"
}

# Prints the arguments of the last recorded installer call, separated by single spaces.
last_args() {
  awk '/^CALL$/ { args = ""; n = 0; next }
       /^ARG / { sub(/^ARG /, ""); args = args (n ? " " : "") $0; n++ }
       END { print args }' "$CALLS" 2>/dev/null
}

# Succeeds when the last installer call had exactly these arguments. $1 = expected text.
args_are() { [ "$(last_args)" = "$1" ]; }

# Clears the files and folders that a previous check may have left behind.
# The server log and the curl spy log are emptied too, so each case sees only its own requests.
reset_state() {
  rm -f "$IDENTITY" "$CALLS" "$TOKEN_FILE" "$LOG_FILE" "$OUT" "$CURL_ARGV"
  rm -rf "$STAGING" "$LOGS_DIR"
  if [ -n "$SERVER_PID" ]; then
    : >"$SERVER_LOG"
  fi
}

# Runs one rendered script. $1 = variant, $2 = install or uninstall.
# Output (stdout and stderr together) goes to $OUT. Sets RC to the exit code.
run_script() {
  bash "$BUILD/$1/$2.sh" >"$OUT" 2>&1
  RC=$?
}

# Installs unzip, python3, openssl and find (findutils) when they are missing.
# Minimal images such as amazonlinux:2023 do not include find, and real hosts do.
# openssl makes the self-signed certificate for the local HTTPS test server.
install_tools() {
  local -a missing=()
  command -v unzip >/dev/null 2>&1 || missing+=(unzip)
  command -v python3 >/dev/null 2>&1 || missing+=(python3)
  command -v find >/dev/null 2>&1 || missing+=(findutils)
  command -v openssl >/dev/null 2>&1 || missing+=(openssl)
  if [ "${#missing[@]}" -eq 0 ]; then
    echo "Tools already present: unzip, python3, openssl and find."
    return 0
  fi

  echo "Installing missing tools: ${missing[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null && apt-get install -y -qq "${missing[@]}" >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q "${missing[@]}" >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q "${missing[@]}" >/dev/null
  else
    echo "No supported package manager (apt-get, dnf or yum) was found."
    return 1
  fi

  command -v unzip >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 && command -v find >/dev/null 2>&1 \
    && command -v openssl >/dev/null 2>&1
}

# Builds a PATH folder that has every command except unzip and python.
# Used to check the "no extractor" error.
make_no_extractor_dir() {
  local dir name f
  rm -rf "$NOEXT_DIR"
  mkdir -p "$NOEXT_DIR"
  for dir in /bin /usr/bin /usr/local/bin; do
    [ -d "$dir" ] || continue
    for f in "$dir"/*; do
      name=$(basename "$f")
      case "$name" in
        unzip|funzip|zipinfo|bsdtar|python|python[0-9]*) continue ;;
      esac
      if [ -x "$f" ] && [ ! -e "$NOEXT_DIR/$name" ]; then
        ln -s "$f" "$NOEXT_DIR/$name"
      fi
    done
  done
}

# Writes a fresh identity file, as if the connector were already installed.
make_identity() {
  mkdir -p "$(dirname "$IDENTITY")"
  echo '{"assetId":"pre-existing"}' >"$IDENTITY"
}

# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------

# 1. A fresh install runs the installer once with the expected arguments.
case_fresh_install() {
  begin_case "1. Fresh install runs the installer once with the expected arguments"
  reset_state
  export FAKE_MODE=connected
  run_script default install
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "installer was called once" [ "$(calls_count)" -eq 1 ]
  check "installer arguments are: -install -token <token> -run-as zn-user" \
    args_are "-install -token $TOKEN -run-as zn-user"
  check "installer reported version 9.9.9.9" has_text "$OUT" "version=9.9.9.9"
  check "identity file was written by the installer" test -f "$IDENTITY"
  end_case
}

# 2. An existing install is skipped (no installer call), but the result is still reported.
case_skip_when_installed() {
  begin_case "2. Existing identity file skips the install"
  reset_state
  make_identity
  export FAKE_MODE=connected
  run_script default install
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "the output says the install was skipped" has_regex "$OUT" "skipping the install"
  check "installer was not called" [ "$(calls_count)" -eq 0 ]
  check "existing identity file is kept" has_text "$IDENTITY" "pre-existing"
  end_case
}

# 3. reinstall = true runs the installer even when the identity file exists.
case_reinstall() {
  begin_case "3. reinstall = true runs the installer again"
  reset_state
  make_identity
  export FAKE_MODE=connected
  run_script reinstall install
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "installer was called once" [ "$(calls_count)" -eq 1 ]
  check "installer arguments are: -install -token <token> -run-as zn-user" \
    args_are "-install -token $TOKEN -run-as zn-user"
  end_case
}

# Runs one install variant and checks the installer arguments it produced.
# $1 = variant, $2 = expected installer arguments after the token.
check_install_args() {
  reset_state
  export FAKE_MODE=connected
  run_script "$1" install
  check "[$1] install script exits 0" [ "$RC" -eq 0 ]
  check "[$1] installer arguments are: -install -token <token> $2" \
    args_are "-install -token $TOKEN $2"
}

# 4. Enrollment options turn into the matching installer arguments.
case_enrollment_combos() {
  begin_case "4. Enrollment options become the matching installer arguments"
  check_install_args enroll_fqdn "-run-as zn-user -allow-create -asset-fqdn connector01.example.com"
  end_case
  begin_case "4b. Static-IP enrollment with a name"
  check_install_args enroll_static "-run-as zn-user -allow-create -with-static-ip -name edge-01"
  end_case
  begin_case "4c. Asset ID with force"
  check_install_args asset_force "-run-as zn-user -force -assetId 0123456789abcdef"
  end_case
}

# 5. download_timeout = 600 is passed to the installer as 600s.
case_download_timeout() {
  begin_case "5. download_timeout 600 becomes ZN_SEGMENT_CONNECTOR_INSTALL_GET_PKG_TIMEOUT=600s"
  reset_state
  export FAKE_MODE=connected
  run_script download600 install
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "installer environment has the 600s timeout" \
    has_line "$CALLS" "ENV ZN_SEGMENT_CONNECTOR_INSTALL_GET_PKG_TIMEOUT=600s"
  end_case
}

# 6. An installer failure exits non-zero and prints the matching hint.
case_installer_failure() {
  begin_case "6. Installer failure (bad token) exits non-zero and shows a hint"
  reset_state
  export FAKE_MODE=bad_token
  run_script default install
  check "install script exits non-zero" [ "$RC" -ne 0 ]
  check "the output has a Hints section" has_regex "$OUT" "hints?:"
  check "the hint says the token is invalid or expired" has_regex "$OUT" "token.*(invalid|expired)"
  check "the run does not report a connected state" lacks_text "$OUT" "state=connected"
  end_case
}

# 7. A token file is read, then removed, and the token text never appears in output or the log.
case_token_file() {
  begin_case "7. token_source = file: token file removed, token not printed or logged"
  reset_state
  printf '%s' "$FILE_TOKEN" >"$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  local saved_b64=${ZN_SEGMENT_CONNECTOR_TOKEN_B64:-}
  unset ZN_SEGMENT_CONNECTOR_TOKEN_B64
  export FAKE_MODE=connected
  run_script token_file install
  export ZN_SEGMENT_CONNECTOR_TOKEN_B64=$saved_b64
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "installer received the token from the file" has_text "$CALLS" "ARG $FILE_TOKEN"
  check "token file was removed" is_absent "$TOKEN_FILE"
  check "token text is absent from the script output" lacks_text "$OUT" "$FILE_TOKEN"
  check "log file exists" test -f "$LOG_FILE"
  check "token text is absent from the log file" lacks_text "$LOG_FILE" "$FILE_TOKEN"
  end_case
}

# 8. A good connection is reported as connected or operational.
case_verify_connected() {
  begin_case "8. Verify: connected connector is reported as connected or operational"
  reset_state
  export FAKE_MODE=connected
  run_script default install
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "result line reports connected or operational" \
    has_regex "$OUT" "ZN_SEGMENT_CONNECTOR_RESULT action=install state=(connected|operational)"
  check "output says the connector is connected" has_text "$OUT" "is connected to"
  end_case
}

# 9. A DNS failure is a warning with a DNS hint, and the exit code stays 0.
case_dns_fail() {
  begin_case "9. Verify: DNS failure gives a warning and a DNS hint, exit 0"
  reset_state
  export FAKE_MODE=dns_fail
  run_script default install
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "result line reports failing" has_text "$OUT" "state=failing"
  check "output has a WARNING" has_text "$OUT" "WARNING"
  check "output has a DNS hint" has_regex "$OUT" "dns"
  end_case
}

# 10. The same DNS failure with verify_strict = true exits 2.
case_dns_fail_strict() {
  begin_case "10. Verify: DNS failure with verify_strict = true exits 2"
  reset_state
  export FAKE_MODE=dns_fail
  run_script strict install
  check "install script exits 2" [ "$RC" -eq 2 ]
  end_case
}

# 11. Uninstall calls the installer's -uninstall and removes the staging folder.
case_uninstall() {
  begin_case "11. Uninstall removes the staging folder"
  reset_state
  export FAKE_MODE=connected
  run_script default install
  check "setup install exits 0" [ "$RC" -eq 0 ]
  check "staging folder exists after install" test -d "$STAGING"
  run_script default uninstall
  check "uninstall script exits 0" [ "$RC" -eq 0 ]
  check "installer was called with -uninstall" has_line "$CALLS" "ARG -uninstall"
  check "staging folder is removed" is_absent "$STAGING"
  check "identity file is removed" is_absent "$IDENTITY"
  end_case
}

# 12. With no unzip and no python, the install stops with a clear error.
case_no_extractor() {
  begin_case "12. No unzip and no python: clear error, installer never runs"
  reset_state
  export FAKE_MODE=connected
  PATH=$NOEXT_DIR "$BASH_BIN" "$BUILD/default/install.sh" >"$OUT" 2>&1
  RC=$?
  check "install script exits non-zero" [ "$RC" -ne 0 ]
  check "error names unzip or python" has_regex "$OUT" "unzip|python"
  check "installer was not called" [ "$(calls_count)" -eq 0 ]
  end_case
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# Makes a PATH folder with python3 but no curl, no wget and no unzip, so the
# installer_url download and the extraction both have to use python.
make_python_only_dir() {
  local dir name f
  rm -rf "$PY_ONLY_DIR"
  mkdir -p "$PY_ONLY_DIR"
  for dir in /bin /usr/bin /usr/local/bin; do
    [ -d "$dir" ] || continue
    for f in "$dir"/*; do
      name=$(basename "$f")
      case "$name" in
        curl|wget|wget2|unzip|funzip|zipinfo|bsdtar) continue ;;
      esac
      if [ -x "$f" ] && [ ! -e "$PY_ONLY_DIR/$name" ]; then
        ln -s "$f" "$PY_ONLY_DIR/$name"
      fi
    done
  done
  [ -e "$PY_ONLY_DIR/python3" ] && [ ! -e "$PY_ONLY_DIR/curl" ] && [ ! -e "$PY_ONLY_DIR/wget" ]
}

# Makes a PATH folder whose curl writes its arguments to CURL_ARGV, then runs the real
# curl. The token is passed in the curl config input, so it should never show up there.
# Fails (and creates nothing) when curl is not installed in this image.
make_curl_spy() {
  local real
  rm -rf "$SPY_DIR"
  real=$(command -v curl 2>/dev/null) || return 1
  mkdir -p "$SPY_DIR"
  cat >"$SPY_DIR/curl" <<SPYEOF
#!/bin/sh
printf '%s\n' "\$*" >>"$CURL_ARGV"
exec "$real" "\$@"
SPYEOF
  chmod 755 "$SPY_DIR/curl"
}

# Writes the local HTTPS test server, makes its certificate and starts it on
# 127.0.0.1:8443. Sets SERVER_PID. Returns non-zero when it does not start.
start_server() {
  cat >"$SERVER_PY" <<'PYEOF'
import http.server
import os
import ssl
import sys

cert, key, log_path = sys.argv[1], sys.argv[2], sys.argv[3]
token = os.environ["ZN_TEST_TOKEN"]
zip_path = os.environ["ZN_TEST_ZIP"]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        value = self.headers.get("Authorization")
        if value is None:
            presence, match = "absent", "n/a"
        else:
            presence = "present"
            match = "yes" if value == token else "no"
        # Only the path, the status and the header flags are logged, never the header value.
        if path == "/redir":
            status = 302
        elif path == "/installer.zip":
            status = 200 if match == "yes" else 401
        elif path == "/installer-open.zip":
            status = 200
        else:
            status = 404
        with open(log_path, "a") as log:
            log.write("%s %d auth=%s match=%s\n" % (path, status, presence, match))
        if status == 302:
            self.send_response(302)
            self.send_header("Location", "/installer.zip")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif status == 200:
            with open(zip_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, fmt, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PYEOF
  rm -f "$CERT_FILE" "$KEY_FILE"
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 2 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout "$KEY_FILE" -out "$CERT_FILE" >/dev/null 2>&1 || return 1

  : >"$SERVER_LOG"
  ZN_TEST_TOKEN=$TOKEN ZN_TEST_ZIP=$ZIP python3 -I "$SERVER_PY" "$CERT_FILE" "$KEY_FILE" "$SERVER_LOG" \
    >"$SERVER_ERR" 2>&1 &
  SERVER_PID=$!

  # Wait until the port accepts connections (about 10 seconds at most).
  local i=0
  while [ "$i" -lt 50 ]; do
    if (exec 3<>/dev/tcp/127.0.0.1/8443) 2>/dev/null; then
      return 0
    fi
    kill -0 "$SERVER_PID" 2>/dev/null || return 1
    sleep 0.2
    i=$((i + 1))
  done
  return 1
}

# Stops the local HTTPS test server, when it is running.
stop_server() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
    SERVER_PID=""
  fi
}

# Runs the install script of a URL variant. The local zip override is removed for this
# run, so the script downloads from installer_url. $1 = variant, $2 = PATH (optional).
# Output goes to $OUT. Sets RC to the exit code.
run_url_script() {
  local path=${2:-$PATH}
  env -u ZN_SEGMENT_CONNECTOR_INSTALLER_ZIP PATH="$path" "$BASH_BIN" "$BUILD/$1/install.sh" >"$OUT" 2>&1
  RC=$?
}

# ---------------------------------------------------------------------------
# installer_url checks (local HTTPS server)
# ---------------------------------------------------------------------------

# 13. installer_url with installer_url_token_header: the token is sent in the header, the
# server accepts it, and the token never reaches the output, the log or the curl arguments.
case_url_header() {
  begin_case "13. installer_url + token header: download sends the token and the install works"
  reset_state
  export FAKE_MODE=connected
  if [ -x "$SPY_DIR/curl" ]; then
    run_url_script url_header "$SPY_DIR:$PATH"
  else
    run_url_script url_header
  fi
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "installer was called once" [ "$(calls_count)" -eq 1 ]
  check "installer arguments are: -install -token <token> -run-as zn-user" \
    args_are "-install -token $TOKEN -run-as zn-user"
  check "server saw the Authorization header with the token (200)" \
    has_text "$SERVER_LOG" "/installer.zip 200 auth=present match=yes"
  check "server log has no token value" lacks_text "$SERVER_LOG" "$TOKEN"
  check "script output has no token value" lacks_text "$OUT" "$TOKEN"
  check "install log has no token value" lacks_text "$LOG_FILE" "$TOKEN"
  if [ -x "$SPY_DIR/curl" ]; then
    check "curl ran through the argv spy" test -s "$CURL_ARGV"
    check "curl reads the header from its config input (-K -)" has_text "$CURL_ARGV" "-K -"
    check "curl command line has no token" lacks_text "$CURL_ARGV" "$TOKEN"
  else
    echo "    NOTE  curl is not installed in this image, so the download used wget or python;"
    echo "          the curl argument check does not apply here"
  fi
  end_case
}

# 14. installer_url without a token header: the server sees no Authorization header.
case_url_noheader() {
  begin_case "14. installer_url without a token header: no Authorization header is sent"
  reset_state
  export FAKE_MODE=connected
  run_url_script url_noheader
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "installer was called once" [ "$(calls_count)" -eq 1 ]
  check "installer arguments are: -install -token <token> -run-as zn-user" \
    args_are "-install -token $TOKEN -run-as zn-user"
  check "server saw no Authorization header on /installer-open.zip (200)" \
    has_text "$SERVER_LOG" "/installer-open.zip 200 auth=absent match=n/a"
  end_case
}

# 15. No token: the script stops before it downloads anything (the token is read first).
case_url_missing_token() {
  begin_case "15. installer_url with no token: fails before the download"
  reset_state
  export FAKE_MODE=connected
  local saved_b64=${ZN_SEGMENT_CONNECTOR_TOKEN_B64:-}
  unset ZN_SEGMENT_CONNECTOR_TOKEN_B64
  run_url_script url_header
  export ZN_SEGMENT_CONNECTOR_TOKEN_B64=$saved_b64
  check "install script exits 1" [ "$RC" -eq 1 ]
  check "output says no enrollment token was found" has_text "$OUT" "No enrollment token was found"
  check "server got no download request" [ ! -s "$SERVER_LOG" ]
  check "installer was not called" [ "$(calls_count)" -eq 0 ]
  end_case
}

# 16. A wrong token: the server answers 401, the script fails, the installer never runs.
case_url_wrong_token() {
  begin_case "16. installer_url with a wrong token: exit non-zero, no installer run, hint names installer_url"
  reset_state
  export FAKE_MODE=connected
  local saved_b64=${ZN_SEGMENT_CONNECTOR_TOKEN_B64:-}
  export ZN_SEGMENT_CONNECTOR_TOKEN_B64=$WRONG_B64
  run_url_script url_header
  export ZN_SEGMENT_CONNECTOR_TOKEN_B64=$saved_b64
  check "install script exits non-zero" [ "$RC" -ne 0 ]
  check "server answered the wrong token with 401" \
    has_text "$SERVER_LOG" "/installer.zip 401 auth=present match=no"
  check "output names installer_url" has_text "$OUT" "installer_url"
  check "installer was not called" [ "$(calls_count)" -eq 0 ]
  check "run does not report a connected state" lacks_text "$OUT" "state=connected"
  check "wrong token is absent from the output" lacks_text "$OUT" "$WRONG_TOKEN"
  check "wrong token is absent from the log" lacks_text "$LOG_FILE" "$WRONG_TOKEN"
  end_case
}

# 17. A redirect is not followed when the token header is set: exit non-zero and the
# server never gets a request for the redirect target.
case_url_redirect_refused() {
  begin_case "17. installer_url + token header with a 302: redirect refused, exit non-zero"
  reset_state
  export FAKE_MODE=connected
  run_url_script url_redirect
  check "install script exits non-zero" [ "$RC" -ne 0 ]
  check "server answered /redir with 302" has_text "$SERVER_LOG" "/redir 302 auth=present match=yes"
  check "server got no follow-up request to /installer.zip" lacks_text "$SERVER_LOG" "/installer.zip"
  check "installer was not called" [ "$(calls_count)" -eq 0 ]
  check "output says redirects are not followed" has_text "$OUT" "Redirects are not followed"
  end_case
}

# 18. Python only (no curl, no wget, no unzip): the download and the extraction use python,
# and the token header still reaches the server.
case_url_python_only() {
  begin_case "18. Python only (no curl, wget or unzip): python downloads and extracts the zip"
  reset_state
  export FAKE_MODE=connected
  run_url_script url_header "$PY_ONLY_DIR"
  check "install script exits 0" [ "$RC" -eq 0 ]
  check "installer was called once" [ "$(calls_count)" -eq 1 ]
  check "installer arguments are: -install -token <token> -run-as zn-user" \
    args_are "-install -token $TOKEN -run-as zn-user"
  check "server saw the Authorization header with the token (200)" \
    has_text "$SERVER_LOG" "/installer.zip 200 auth=present match=yes"
  end_case
}

# Prints the name of the Linux distribution in this container.
os_name() {
  # The file /etc/os-release is present in every image we use.
  # shellcheck disable=SC1091
  ( . /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}" )
}

main() {
  local variant
  echo "Linux container checks"
  echo "Image: $(os_name)"

  if ! install_tools; then
    echo "FAIL  could not install unzip and python3"
    exit 1
  fi
  echo "Tools: $(command -v unzip) $(command -v python3)"

  if [ ! -f "$ZIP" ]; then
    echo "ERROR: $ZIP is missing. Run tests/docker/run-docker-tests.sh on the host."
    exit 1
  fi
  for variant in $VARIANTS; do
    if [ ! -f "$BUILD/$variant/install.sh" ] || [ ! -f "$BUILD/$variant/uninstall.sh" ]; then
      echo "ERROR: rendered scripts for '$variant' are missing. Run tests/run-offline-tests.sh first."
      exit 1
    fi
  done

  # Settings every script run inherits: the installer zip (from the fake) and the token.
  export ZN_SEGMENT_CONNECTOR_INSTALLER_ZIP=$ZIP
  export ZN_SEGMENT_CONNECTOR_TOKEN_B64=$TOKEN_B64
  make_no_extractor_dir

  # The installer_url checks need the local HTTPS server. The scripts trust its certificate
  # through CURL_CA_BUNDLE (curl) and SSL_CERT_FILE (python).
  if ! start_server; then
    echo "FAIL  could not start the local HTTPS server on 127.0.0.1:8443"
    stop_server
    exit 1
  fi
  export CURL_CA_BUNDLE=$CERT_FILE
  export SSL_CERT_FILE=$CERT_FILE
  make_curl_spy || echo "Note: curl is not installed; the curl argument check is skipped."
  if ! make_python_only_dir; then
    echo "FAIL  could not build the python-only PATH folder"
  fi

  case_fresh_install
  case_skip_when_installed
  case_reinstall
  case_enrollment_combos
  case_download_timeout
  case_installer_failure
  case_token_file
  case_verify_connected
  case_dns_fail
  case_dns_fail_strict
  case_uninstall
  case_no_extractor
  case_url_header
  case_url_noheader
  case_url_missing_token
  case_url_wrong_token
  case_url_redirect_refused
  case_url_python_only

  stop_server
  rm -rf "$NOEXT_DIR" "$PY_ONLY_DIR" "$SPY_DIR"
  rm -f "$CERT_FILE" "$KEY_FILE" "$SERVER_PY" "$SERVER_LOG" "$SERVER_ERR" "$CURL_ARGV"
  unset CURL_CA_BUNDLE SSL_CERT_FILE
  reset_state

  echo
  echo "Linux container result: $PASS passed, $FAIL failed"
  [ "$FAIL" -eq 0 ]
}

main
