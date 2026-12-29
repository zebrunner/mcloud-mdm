#!/bin/bash
# The end-to-end test of the Android agent with the secret of its device (README.md#per-device-secrets) on an Android
# device of adb (an emulator: the host is 10.0.2.2 for it): Headwind MDM, mcloud-mdm (the gateway, the MQTT proxy) and
# nginx with a pinned self-signed certificate in docker (tests/android_e2e/compose.yml), the agent APK of make agent.
# The agent of the shared secret keeps its server, the device is enrolled with android/enroll.sh (the agent becomes its
# device owner, the secret of its device replaces the shared one), gets a signed command, the shared secret is refused
# for it, and it is released with android/release.sh.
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

# restricted <restriction>: the user restriction is in effect on the device (dumpsys user: the same on Android 14 and
# 16, the dump of the device policy is not)
# called by wait_for
# shellcheck disable=SC2329
restricted() {
  adb -s "$SERIAL" shell dumpsys user | tr -d '\r' | grep -qx "[[:space:]]*$1"
}

# muted: the device is muted (its master mute where the audio dump shows it, Android 16; else its restriction)
# called by wait_for
# shellcheck disable=SC2329
muted() {
  local audio
  audio="$(adb -s "$SERIAL" shell dumpsys audio)"
  if grep -q mMasterMute <<< "$audio"; then
    grep -q "mMasterMute=true" <<< "$audio"
  else
    restricted disallow_unmute_device
  fi
}

# dpm_has <text>: the device policy dump of the device has the text
# called by wait_for
# shellcheck disable=SC2329
dpm_has() {
  adb -s "$SERIAL" shell dumpsys device_policy | grep -qF "$1"
}

# setting_is <namespace> <key> <value>: a setting of the device has the value
# called by wait_for
# shellcheck disable=SC2329
setting_is() {
  [[ "$(adb -s "$SERIAL" shell settings get "$1" "$2" | tr -d '\r')" == "$3" ]]
}

# shell_has <text> <command...>: the output of the adb shell command has the text
# called by wait_for
# shellcheck disable=SC2329
shell_has() {
  adb -s "$SERIAL" shell "${@:2}" | grep -qF "$1"
}

# no_proxy: the device has no global proxy (an empty or a removed setting)
# called by wait_for
# shellcheck disable=SC2329
no_proxy() {
  local host
  host="$(adb -s "$SERIAL" shell settings get global global_http_proxy_host | tr -d '\r')"
  [[ -z "$host" || "$host" == null ]]
}

# hidden <package>: the package is installed and hidden
# called by wait_for
# shellcheck disable=SC2329
hidden() {
  adb -s "$SERIAL" shell pm list packages -u | grep -qx "package:$1" &&
    ! adb -s "$SERIAL" shell pm list packages | grep -qx "package:$1"
}

# health_reported: the admin API has the health of the device (the battery, the storage)
# called by wait_for
# shellcheck disable=SC2329
health_reported() {
  admin GET /api/android | python3 -c 'import json, sys
d = [x for x in json.load(sys.stdin)["devices"] if x["serial"] == sys.argv[1]]
sys.exit(0 if d and (d[0].get("health") or {}).get("storage_total_mb") else 1)' "$SERIAL"
}

# frp_applied: the agent set the factory reset protection policy, or found the device without the FRP data (an
# emulator may have none)
# called by wait_for
# shellcheck disable=SC2329
frp_applied() {
  local log
  log="$(admin GET "/api/android/log?serial=${SERIAL}")"
  grep -qF "factory reset protection off: no account" <<< "$log" ||
    grep -qF "factory reset protection policy: not supported on this device" <<< "$log"
}

# preset <name> <on: true|false> [<params JSON>]: a preset of the device through the admin API
preset() {
  admin POST /api/android/preset '{"serial":"'"$SERIAL"'","name":"'"$1"'","on":'"$2"',"params":'"${3:-{\}}"'}'
}

# power_menu_closes: opens the power menu (its button of the quick settings) and reports it closed by the guard
# called by wait_for
# shellcheck disable=SC2329
power_menu_closes() {
  local xy focus
  adb -s "$SERIAL" shell input keyevent KEYCODE_WAKEUP
  adb -s "$SERIAL" shell wm dismiss-keyguard
  adb -s "$SERIAL" shell cmd statusbar expand-settings
  sleep 2
  adb -s "$SERIAL" shell uiautomator dump /sdcard/e2e-ui.xml > /dev/null 2>&1
  # the center of the power button (pm_lite of AOSP, power_button of Samsung)
  xy="$(adb -s "$SERIAL" shell cat /sdcard/e2e-ui.xml | python3 -c 'import re, sys
for n in re.findall(r"<node ([^>]*)>", sys.stdin.read()):
    if re.search(r"resource-id=\"[^\"]*:id/(pm_lite|power_button)\"", n):
        a, b, c, d = map(int, re.search(r"bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]\"", n).groups())
        print((a + c) // 2, (b + d) // 2)
        break')"
  adb -s "$SERIAL" shell rm -f /sdcard/e2e-ui.xml
  [[ -n "$xy" ]] || return 1
  # shellcheck disable=SC2086 # the x and the y
  adb -s "$SERIAL" shell input tap $xy
  sleep 3
  focus="$(adb -s "$SERIAL" shell dumpsys window | grep -m 1 mCurrentFocus)"
  adb -s "$SERIAL" shell cmd statusbar collapse
  [[ "$focus" != *ActionsDialog* && "$focus" != *"Phone options"* ]] && device_log_has "the power menu closed"
}

# guard_enabled: the accessibility service of the power menu guard is enabled
# called by wait_for
# shellcheck disable=SC2329
guard_enabled() {
  adb -s "$SERIAL" shell settings get secure enabled_accessibility_services | grep -q "mcloud.PowerGuard"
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

# staged_setup <JSON>: the staged setup of the agent; the output of the call
staged_setup() {
  printf '%s' "$1" | adb -s "$SERIAL" shell content write --uri content://com.hmdm.launcher.mcloud/setup
  adb -s "$SERIAL" shell content call --uri content://com.hmdm.launcher.mcloud --method setup 2>&1
}

# with <JSON> <key> <value>: the JSON with the value of the key replaced
with() {
  python3 -c 'import json, sys
d = json.loads(sys.argv[1])
d[sys.argv[2]] = sys.argv[3]
print(json.dumps(d))' "$@"
}

section "an agent of the shared secret keeps its server (6.40.5-mcloud)"
adb -s "$SERIAL" install -r "$AGENT_APK" > /dev/null
answer="$(curl -sk -H "Authorization: Bearer $(secret MDM_ENROLL_TOKEN)" \
  "https://127.0.0.1:8443/android/enroll?serial=${SERIAL}&format=shell&staged=1")"
check_not_contains "no command line with a secret by default (MDM_ANDROID_LEGACY_SETUP=false)" "command" "$answer"
staged="$(sed -n 's/^staged=//p' <<< "$answer")"
check_contains "the setup with the shared secret (an agent before 6.40.2-mcloud)" "Result: Bundle[" "$(staged_setup "$staged")"
check_contains "the agent has the shared secret" "auth=shared" \
  "$(adb -s "$SERIAL" shell content call --uri content://com.hmdm.launcher.mcloud --method status)"
check_contains "the shared secret does not move it to another server" "the shared secret may not set another server" \
  "$(staged_setup "$(with "$staged" baseUrl https://203.0.113.10:8443)")"
check_contains "nor pins another key" "the shared secret may not set other TLS pins" \
  "$(staged_setup "$(with "$staged" pin 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=)")"
check_contains "nor names another device" "the shared secret may not set another device ID" \
  "$(staged_setup "$(with "$staged" deviceId R3CX00000AA)")"
check_contains "the server is the one of its setup" "baseUrl=https://${E2E_HOST}:8443" \
  "$(adb -s "$SERIAL" shell content call --uri content://com.hmdm.launcher.mcloud --method status)"

section "the enrollment with the secret of the device"
output="$(MDM_URL=https://127.0.0.1:8443 MDM_ENROLL_TOKEN="$(secret MDM_ENROLL_TOKEN)" CURL_OPTS=-k ADB="adb" \
  bash android/enroll.sh "$SERIAL" e2e 2>&1)"
check_contains "android/enroll.sh sets the agent up with the secret of the device" "the setup with the secret of the device" "$output"
check_contains "the agent is the device owner" "deviceOwner=true" "$output"
check_contains "the agent has the secret of its device" "auth=device" "$output"
check_contains "the agent has the pin" "pinned=true" "$output"
check_contains "the agent got WRITE_SECURE_SETTINGS (6.40.4-mcloud)" "WRITE_SECURE_SETTINGS granted" "$output"
check_contains "and reports it" "secureSettings=true" "$output"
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

section "the farm policies of the agent (6.40.3-mcloud)"
# the cell broadcast app of the image (the AOSP or the Google one)
alerts="$(adb -s "$SERIAL" shell pm list packages -u | tr -d '\r' | sed -n 's/^package://p' |
  grep -m 1 -E '^com\.(google\.)?android\.cellbroadcastreceiver$')"
for name in screen-on keyguard-off muted calls-sms-off alerts-off swupdate-freeze; do
  check_contains "the preset ${name}" '"ok":true' "$(preset "$name" true)"
done
check_contains "the preset lockscreen-info with its text" '"ok":true' "$(preset lockscreen-info true '{"text":"E2E %NUMBER%"}')"
# a proxy that is down: the tests would lose the network, the agent keeps its server
check_contains "the preset proxy" '"ok":true' "$(preset proxy true '{"proxy":"10.0.2.2:9"}')"
check_contains "a wrong proxy is refused" "host:port" "$(preset proxy true '{"proxy":"no port"}')"
run_check "stay awake while charging" wait_for 120 setting_is global stay_on_while_plugged_in 7
run_check "no lock screen" wait_for 60 shell_has true locksettings get-disabled
run_check "the device is muted (disallow_unmute_device)" wait_for 60 muted
run_check "no calls, no SMS" wait_for 60 restricted no_sms
run_check "the freeze period of the system updates" wait_for 60 dpm_has "freezes: ["
run_check "the global proxy" wait_for 60 setting_is global global_http_proxy_host 10.0.2.2
if [[ -n "$alerts" ]]; then
  run_check "the alerts app ${alerts} is hidden" wait_for 60 hidden "$alerts"
else
  skip_check "the alerts app is hidden" "the image has no cell broadcast app"
fi
# the text with the serial Headwind MDM filled in (the quotes of the log line are escaped in its JSON)
run_check "the lock screen info" wait_for 120 device_log_has "E2E ${SERIAL}"
check_contains "a command with the proxy down" '"ok":true' \
  "$(admin POST /api/android/command '{"serial":"'"$SERIAL"'","name":"run-command","args":{"command":"echo E2E-PROXY"}}')"
run_check "the agent reaches its server around the proxy" wait_for 120 device_log_has "Result: E2E-PROXY"
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out "${WORK}/ca.crt" -days 2 \
  -subj "/CN=mcloud-mdm-e2e-ca" > /dev/null 2>&1
check_contains "the command ca-cert" '"ok":true' "$(admin POST /api/android/command "$(python3 -c 'import json, sys
print(json.dumps({"serial": sys.argv[1], "name": "ca-cert", "args": {"pem": open(sys.argv[2]).read()}}))' "$SERIAL" "${WORK}/ca.crt")")"
run_check "the CA is installed" wait_for 120 device_log_has "CA installed: CN=mcloud-mdm-e2e-ca"
check_contains "a command needs its arguments" "password is required" \
  "$(admin POST /api/android/command '{"serial":"'"$SERIAL"'","name":"wifi","args":{"ssid":"E2E"}}')"
run_check "the health of the device is reported" wait_for 120 health_reported
check_contains "the preset battery-limit" '"ok":true' "$(preset battery-limit true)"
run_check "battery-limit: nothing to set on a device of another maker" wait_for 120 device_log_has "battery limit: not a Samsung"
check_contains "the preset power-menu-off" '"ok":true' "$(preset power-menu-off true)"
run_check "the power menu guard is enabled (an accessibility service of the agent)" wait_for 120 guard_enabled
# three tries: the quick settings of a slow emulator may not be open yet when the power button is looked for
run_check "the power menu closes at once" wait_for 3 power_menu_closes

section "the factory reset protection (6.40.7-mcloud)"
check_contains "the preset frp-off" '"ok":true' "$(preset frp-off true)"
run_check "the agent applies the policy" wait_for 120 frp_applied
check_contains "the preset frp-accounts needs the accounts of the farm" "MDM_ANDROID_FRP_ACCOUNTS" "$(preset frp-accounts true)"
check_contains "the wipe needs its confirmation" "type WIPE to confirm" \
  "$(admin POST /api/android/command '{"serial":"'"$SERIAL"'","name":"wipe"}')"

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
check_contains "the release clears the token of the agent (6.40.5-mcloud)" "secretSet=false" \
  "$(adb -s "$SERIAL" shell content call --uri content://com.hmdm.launcher.mcloud --method status)"
check_not_contains "no device owner on the device" "com.hmdm.launcher" "$(adb -s "$SERIAL" shell dpm list-owners)"
run_check "the release undoes stay awake" wait_for 30 setting_is global stay_on_while_plugged_in 0
run_check "and the global proxy" wait_for 30 no_proxy
check_not_contains "and the power menu guard" "PowerGuard" \
  "$(adb -s "$SERIAL" shell settings get secure enabled_accessibility_services)"
if [[ -n "$alerts" ]]; then
  check "and shows the alerts app again" "package:${alerts}" \
    "$(adb -s "$SERIAL" shell pm list packages | tr -d '\r' | grep -x "package:${alerts}")"
fi

finish
