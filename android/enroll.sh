#!/bin/bash
# Enrolls an Android device of this host into mcloud-mdm over adb (README.md#android): the agent becomes the device
# owner without a factory reset and connects to Headwind MDM. adb alone cannot remove it: android/release.sh does.
#   MDM_URL=https://mcloud.example.com MDM_ENROLL_TOKEN=... android/enroll.sh <serial> [name]
# CURL_OPTS adds options of curl (e.g. --cacert ca.crt), ADB the adb command (e.g. "adb -H host").
set -euo pipefail

serial="${1:?usage: android/enroll.sh <serial> [name]}"
name="${2:-}"
: "${MDM_URL:?the public URL of mcloud-mdm}"
: "${MDM_ENROLL_TOKEN:?the enrollment token of mcloud-mdm}"
read -r -a curl_opts <<< "${CURL_OPTS:-}"
read -r -a adb_cmd <<< "${ADB:-adb}"
agent=com.hmdm.launcher
admin="${agent}/.AdminReceiver"

adb_s() { "${adb_cmd[@]}" -s "$serial" "$@"; }

[[ "$(adb_s get-state 2> /dev/null)" == device ]] || {
  echo "enroll: ${serial} is not an adb device of this host (adb devices)" >&2
  exit 1
}

# adb installs only a file named *.apk
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
apk="${work}/mcloud-mdm-agent.apk"
curl -fsS "${curl_opts[@]}" -o "$apk" "${MDM_URL%/}/android/agent.apk"
# staged=1: the JSON of the staged form (staged=) and the command of the argument form (command=, unless the server
# allows the staged form only); an older server answers the command only
answer="$(curl -fsS "${curl_opts[@]}" -H "Authorization: Bearer ${MDM_ENROLL_TOKEN}" -G \
  --data-urlencode "serial=${serial}" --data-urlencode "name=${name}" --data-urlencode "format=shell" \
  --data-urlencode "staged=1" "${MDM_URL%/}/android/enroll")"
# staged_device= and command_device= carry the secret of the device (an agent with the feature device, 6.40.2-mcloud+,
# and a server with MDM_ANDROID_DEVICE_KEY), staged= and command= the shared secret (while the server allows it)
staged_device="$(sed -n 's/^staged_device=//p' <<< "$answer")"
configure_device="$(sed -n 's/^command_device=//p' <<< "$answer")"
staged="$(sed -n 's/^staged=//p' <<< "$answer")"
configure="$(sed -n 's/^command=//p' <<< "$answer")"
if [[ -z "$staged_device" && -z "$configure_device" && -z "$staged" && -z "$configure" ]]; then
  configure="$(head -n 1 <<< "$answer")"
fi

echo "enroll: installing the agent on ${serial}"
adb_s install -r "$apk" > /dev/null
# an agent made the device owner while it was a test-only app stays removable over adb (Android keeps the flag of
# the moment): its device owner is set again
if grep -q "testOnlyAdmin=true" < <(adb_s shell dumpsys device_policy); then
  echo "enroll: the device owner is a test-only admin, setting it again"
  adb_s shell dpm remove-active-admin "$admin" > /dev/null
fi
if grep -q "$admin" < <(adb_s shell dpm list-owners); then
  echo "enroll: the agent is the device owner already"
else
  # Android refuses a device owner on a device with accounts or a second user: the output tells which
  adb_s shell dpm set-device-owner "$admin"
fi
# the settings the device owner cannot set (the battery limit of Samsung, the power menu guard): a development
# permission adb grants; an agent before 6.40.4-mcloud has not requested it
if adb_s shell pm grant "$agent" android.permission.WRITE_SECURE_SETTINGS > /dev/null 2>&1; then
  echo "enroll: WRITE_SECURE_SETTINGS granted"
fi
# the staged form (an agent with the feature staged, Android 9+): the setup goes on the stdin of content write (printf
# is a builtin), the call has no argument: the secret is in no command line on the device, where every process of
# the shell uid reads them; else the argument form. The secret of the device for an agent with the feature device.
sdk="$(adb_s shell getprop ro.build.version.sdk | tr -dc '0-9')"
features="$(adb_s shell content call --uri "content://${agent}.mcloud" --method status | tr -d '\r')"
can_stage=""
if [[ "${sdk:-0}" -ge 28 && "$features" =~ features=[a-z,]*staged ]]; then
  can_stage=1
fi
if [[ ! "$features" =~ features=[a-z,]*device ]]; then
  staged_device=""
  configure_device=""
fi
if [[ -n "$staged_device" && -n "$can_stage" ]]; then
  echo "enroll: the setup with the secret of the device"
  printf '%s' "$staged_device" | adb_s shell content write --uri "content://${agent}.mcloud/setup"
  result="$(adb_s shell content call --uri "content://${agent}.mcloud" --method setup)"
elif [[ -n "$configure_device" ]]; then
  echo "enroll: the setup with the secret of the device in its arguments (no content write before Android 9)"
  result="$(adb_s shell "$configure_device")"
elif [[ -n "$staged" && -n "$can_stage" ]]; then
  printf '%s' "$staged" | adb_s shell content write --uri "content://${agent}.mcloud/setup"
  result="$(adb_s shell content call --uri "content://${agent}.mcloud" --method setup)"
elif [[ -n "$configure" ]]; then
  echo "enroll: no staged setup (a new agent and server, Android 9+): the setup has the secret in its arguments"
  result="$(adb_s shell "$configure")"
else
  echo "enroll: the server allows no setup this agent takes (the secret of the device needs the agent 6.40.2-mcloud+:" \
    "MDM_ANDROID_SHARED_SECRET_ALLOWED=false; the staged form a new agent and Android 9+: MDM_ANDROID_LEGACY_SETUP=false)" >&2
  exit 1
fi
if [[ "$result" != *"Result: Bundle["* ]]; then
  echo "enroll: the setup of the agent failed: $(head -n 2 <<< "$result" | tr -d '\r')" >&2
  exit 1
fi
adb_s shell am start -n "${agent}/.ui.MainActivity" > /dev/null
# the agent loads its configuration, then the system launcher comes back
sleep 10
adb_s shell content call --uri "content://${agent}.mcloud" --method status
