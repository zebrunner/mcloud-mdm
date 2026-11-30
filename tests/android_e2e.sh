#!/bin/bash
# The end-to-end test of the Android agent with the secret of its device (README.md#per-device-secrets) on an Android
# device of adb (an emulator: the host is 10.0.2.2 for it): Headwind MDM, mcloud-mdm (the gateway, the MQTT proxy) and
# nginx with a pinned self-signed certificate in docker (tests/android_e2e/compose.yml), the agent APK of make agent.
# The device is enrolled with android/enroll.sh (the agent becomes its device owner), gets a signed command, the shared
# secret is refused for it, and it is released with android/release.sh.
#   make agent AGENT_KEYSTORE=<a test key> ...; make android-e2e
# AGENT_APK: the agent (bin/mcloud-mdm-agent.apk), IMAGE: mcloud-mdm (built when missing, REBUILD=true builds it anyway),
# SERIAL: the adb serial of the device (the only one by default), E2E_HOST: the host as the device reaches it.
# Never on a device of a farm: it becomes the device owner of the test server, then is released.
source "$(dirname "$0")/lib.sh"
cd "$REPO" || exit 1

IMAGE="${IMAGE:-mcloud-mdm:test}"
AGENT_APK="${AGENT_APK:-bin/mcloud-mdm-agent.apk}"
E2E_HOST="${E2E_HOST:-10.0.2.2}"
STACK="${WORK}/stack"
export TMPDIR="$WORK"

require_cmd docker
require_cmd adb
require_cmd openssl
require_cmd python3
docker info > /dev/null 2>&1 || skip "requires a running docker daemon"
[[ -f "$AGENT_APK" ]] || skip "requires the agent APK ${AGENT_APK} (make agent)"
if [[ -z "${SERIAL:-}" ]]; then
  SERIAL="$(adb devices | awk 'NR > 1 && $2 == "device" { print $1 }')"
  [[ "$(wc -w <<< "$SERIAL")" -eq 1 ]] || skip "requires one adb device (or SERIAL), found: ${SERIAL:-none}"
fi

# compose <arguments...>: docker compose of the stack
compose() {
  docker compose --project-directory "$STACK" -f "${STACK}/compose.yml" "$@"
}

# cleanup: the stack and its volumes; the agent leaves the device
# called by the EXIT trap of lib.sh
# shellcheck disable=SC2329
cleanup() {
  if [[ -n "${KEEP_STACK:-}" ]]; then
    return
  fi
  adb -s "$SERIAL" uninstall com.hmdm.launcher > /dev/null 2>&1
  compose down -v > /dev/null 2>&1
}

# secret <name>: a value of the secrets of the stack
secret() {
  sed -n "s/^$1=//p" "${STACK}/secrets.env"
}

# admin <method> <path> [<JSON>]: the admin API of mcloud-mdm
admin() {
  local args=(-s -X "$1" -H "Authorization: Bearer $(secret MDM_ADMIN_TOKEN)")
  [[ -n "${3:-}" ]] && args+=(-H 'Content-Type: application/json' -d "$3")
  curl "${args[@]}" "http://127.0.0.1:19101$2"
}

# code <path> <curl options...>: the HTTP status of a request to the proxy of the stack
code() {
  curl -sk -o /dev/null -w '%{http_code}' "${@:2}" "https://127.0.0.1:8443$1"
}

# wait_for <seconds> <command...>: until the command succeeds
# called by run_check
# shellcheck disable=SC2329
wait_for() {
  local i
  for ((i = 0; i < $1; i++)); do
    "${@:2}" > /dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

# device_log_has <text>: the device log of the agent has the text (the log the agent uploads to Headwind MDM)
# called by wait_for
# shellcheck disable=SC2329
device_log_has() {
  admin GET "/api/android/log?serial=${SERIAL}" | grep -qF "$1"
}

# headwind_ready: Headwind MDM answers mcloud-mdm (the status of a node)
# called by wait_for
# shellcheck disable=SC2329
headwind_ready() {
  [[ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(secret MDM_ENROLL_TOKEN)" \
    "https://127.0.0.1:8443/android/status?serial=${SERIAL}" -k)" == 200 ]]
}

section "the stack"
mkdir -p "${STACK}/ssl" "${STACK}/android"
cp tests/android_e2e/compose.yml tests/android_e2e/nginx.conf android/hmdm-entrypoint.sh android/hmdm-init.sh \
  android/hmdm.sha256 "$STACK/"
cp "$AGENT_APK" "${STACK}/android/mcloud-mdm-agent.apk"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "${STACK}/ssl/ssl.key" -out "${STACK}/ssl/ssl.crt" -days 2 \
  -subj "/CN=mcloud-mdm-e2e" > /dev/null 2>&1
chmod 644 "${STACK}/ssl/ssl.key"
pin="$(openssl x509 -in "${STACK}/ssl/ssl.crt" -pubkey -noout | openssl pkey -pubin -outform der |
  openssl dgst -sha256 -binary | openssl base64)"
shared="$(openssl rand -hex 24)"
sql="$(openssl rand -hex 24)"
{
  echo "MDM_ENROLL_TOKEN=$(openssl rand -hex 24)"
  echo "MDM_ADMIN_TOKEN=$(openssl rand -hex 24)"
  echo "NANOHUB_API_KEY=$(openssl rand -hex 24)"
  echo "HMDM_PASSWORD=$(openssl rand -hex 24)"
  echo "HMDM_SHARED_SECRET=${shared}"
  echo "SHARED_SECRET=${shared}"
  echo "MDM_ANDROID_DEVICE_KEY=$(openssl rand -hex 32)"
  echo "SQL_PASS=${sql}"
  echo "POSTGRES_PASSWORD=${sql}"
  echo "PGPASSWORD=${sql}"
  echo "HMDM_MQTT_ADMIN_PASSWORD=$(openssl rand -hex 16)"
} > "${STACK}/secrets.env"
printf 'E2E_HOST=%s\nHMDM_TLS_PIN=%s\nIMAGE=%s\n' "$E2E_HOST" "$pin" "$IMAGE" > "${STACK}/.env"
if [[ "${REBUILD:-}" == "true" ]] || ! docker image inspect "$IMAGE" > /dev/null 2>&1; then
  run_check "the image" docker build --quiet --tag "$IMAGE" .
fi
run_check "the stack starts" compose up -d
run_check "Headwind MDM answers through mcloud-mdm (its first start downloads it)" wait_for 600 headwind_ready
adb -s "$SERIAL" uninstall com.hmdm.launcher > /dev/null 2>&1

section "the enrollment with the secret of the device"
output="$(MDM_URL=https://127.0.0.1:8443 MDM_ENROLL_TOKEN="$(secret MDM_ENROLL_TOKEN)" CURL_OPTS=-k ADB="adb" \
  bash android/enroll.sh "$SERIAL" e2e 2>&1)"
check_contains "android/enroll.sh sets the agent up with the secret of the device" "the setup with the secret of the device" "$output"
check_contains "the agent is the device owner" "deviceOwner=true" "$output"
check_contains "the agent has the secret of its device" "auth=device" "$output"
check_contains "the agent has the pin" "pinned=true" "$output"
run_check "the agent connects to the MQTT proxy with the secret of its device" wait_for 120 \
  sh -c "docker compose --project-directory '$STACK' -f '${STACK}/compose.yml' logs mcloud-mdm | grep -q 'mqtt: agent connected.*device=${SERIAL} mode=device'"
status="$(curl -sk -H "Authorization: Bearer $(secret MDM_ENROLL_TOKEN)" "https://127.0.0.1:8443/android/status?serial=${SERIAL}&format=shell")"
check_contains "the status of the node: its own secret" "auth=device" "$status"
check_contains "and the configuration of the device was loaded" "device_owner=yes" "$status"
check_contains "the summary of the agents" "android agents: 1 device secret, 0 previous device key, 0 shared secret" \
  "$(compose exec -T mcloud-mdm /opt/zebrunner/mcloud-mdm -android-agents)"

section "a signed command"
check_contains "the command is sent" '"ok":true' \
  "$(admin POST /api/android/command '{"serial":"'"$SERIAL"'","name":"run-command","args":{"command":"echo E2E-SIGNED"}}')"
run_check "the agent ran it and uploaded its log through the gateway" wait_for 120 device_log_has "Result: E2E-SIGNED"

section "the shared secret is refused for the device"
legacy="$(printf '%s' "${shared}${SERIAL}" | openssl dgst -sha1 -r | cut -d ' ' -f 1 | tr 'a-f' 'A-F')"
check "a request with the shared secret" "403" \
  "$(code "/hmdm/rest/public/sync/configuration/${SERIAL}" -H "X-Request-Signature: ${legacy}")"
check "a forged signature of the device" "403" \
  "$(code "/hmdm/rest/public/sync/configuration/${SERIAL}" -H "X-MCloud-Device: ${SERIAL}" -H "X-MCloud-Signature: v1=00")"
check "the panel of Headwind MDM is not published" "404" "$(code /hmdm/rest/public/jwt/login)"
mqtt_shared="$(printf '%s' "hmdm${shared}" | openssl dgst -sha1 -r | cut -d ' ' -f 1 | tr 'a-f' 'A-F')"
check "an MQTT login with the shared secret for the device: not authorized" "5" \
  "$(python3 tests/android_e2e/mqtt_login.py 31443 "$SERIAL" hmdm "$mqtt_shared")"
check "the admin of the broker: not authorized" "5" "$(python3 tests/android_e2e/mqtt_login.py 31443 x1234 admin x)"
printf '%s' "{\"token\":\"${shared}\"}" | adb -s "$SERIAL" shell content write --uri content://com.hmdm.launcher.mcloud/release
check_contains "the shared secret does not release the device" "the token (the secret of the server) is required" \
  "$(adb -s "$SERIAL" shell content call --uri content://com.hmdm.launcher.mcloud --method release 2>&1)"

section "the release with the secret of the device"
output="$(MDM_URL=https://127.0.0.1:8443 MDM_ENROLL_TOKEN="$(secret MDM_ENROLL_TOKEN)" CURL_OPTS=-k ADB="adb" \
  bash android/release.sh "$SERIAL" 2>&1)"
check_contains "android/release.sh removes the device owner" "has no device owner" "$output"
check_not_contains "no device owner on the device" "com.hmdm.launcher" "$(adb -s "$SERIAL" shell dpm list-owners)"

finish
