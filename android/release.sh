#!/bin/bash
# Releases an Android device of this host from mcloud-mdm over adb, without the server of the agent (README.md#android):
# the agent removes its device owner, the restrictions go away, no factory reset. The token of the agent (the secret
# of the server) comes from mcloud-mdm with the enrollment token.
#   MDM_URL=https://mcloud.example.com MDM_ENROLL_TOKEN=... android/release.sh <serial> [--uninstall]
# CURL_OPTS adds options of curl (e.g. --cacert ca.crt), ADB the adb command (e.g. "adb -H host").
set -euo pipefail

serial="${1:?usage: android/release.sh <serial> [--uninstall]}"
uninstall="${2:-}"
: "${MDM_URL:?the public URL of mcloud-mdm}"
: "${MDM_ENROLL_TOKEN:?the enrollment token of mcloud-mdm}"
read -r -a curl_opts <<< "${CURL_OPTS:-}"
read -r -a adb_cmd <<< "${ADB:-adb}"
agent=com.hmdm.launcher

adb_s() { "${adb_cmd[@]}" -s "$serial" "$@"; }

[[ "$(adb_s get-state 2> /dev/null)" == device ]] || {
  echo "release: ${serial} is not an adb device of this host (adb devices)" >&2
  exit 1
}

answer="$(curl -fsS "${curl_opts[@]}" -H "Authorization: Bearer ${MDM_ENROLL_TOKEN}" -G \
  --data-urlencode "serial=${serial}" --data-urlencode "staged=1" "${MDM_URL%/}/android/release")"
# staged_device= and command_device=: the tokens of an agent with the feature device (its secret, the shared one);
# staged= and command=: the shared secret
staged_device="$(sed -n 's/^staged_device=//p' <<< "$answer")"
release_device="$(sed -n 's/^command_device=//p' <<< "$answer")"
staged="$(sed -n 's/^staged=//p' <<< "$answer")"
release="$(sed -n 's/^command=//p' <<< "$answer")"
if [[ -z "$staged_device" && -z "$release_device" && -z "$staged" && -z "$release" ]]; then
  release="$(head -n 1 <<< "$answer")"
fi
# the staged form (an agent with the feature staged, Android 9+): the token on the stdin of content write, never in
# a command line on the device; else the argument form
sdk="$(adb_s shell getprop ro.build.version.sdk | tr -dc '0-9')"
features="$(adb_s shell content call --uri "content://${agent}.mcloud" --method status | tr -d '\r')"
can_stage=""
if [[ "${sdk:-0}" -ge 28 && "$features" =~ features=[a-z,]*staged ]]; then
  can_stage=1
fi
if [[ ! "$features" =~ features=[a-z,]*device ]]; then
  staged_device=""
  release_device=""
fi
if [[ -n "$staged_device" && -n "$can_stage" ]]; then
  printf '%s' "$staged_device" | adb_s shell content write --uri "content://${agent}.mcloud/release"
  adb_s shell content call --uri "content://${agent}.mcloud" --method release > /dev/null
elif [[ -n "$release_device" ]]; then
  adb_s shell "$release_device" > /dev/null
elif [[ -n "$staged" && -n "$can_stage" ]]; then
  printf '%s' "$staged" | adb_s shell content write --uri "content://${agent}.mcloud/release"
  adb_s shell content call --uri "content://${agent}.mcloud" --method release > /dev/null
elif [[ -n "$release" ]]; then
  adb_s shell "$release" > /dev/null
else
  echo "release: the server allows no release this agent takes (MDM_ANDROID_SHARED_SECRET_ALLOWED=false needs the" \
    "agent 6.40.2-mcloud+, MDM_ANDROID_LEGACY_SETUP=false a new agent and Android 9+)" >&2
  exit 1
fi
if grep -q "${agent}/" < <(adb_s shell dpm list-owners); then
  echo "release: ${serial} still has the device owner" >&2
  exit 1
fi
echo "release: ${serial} has no device owner"
if [[ "$uninstall" == --uninstall ]]; then
  adb_s uninstall "$agent" > /dev/null
  echo "release: the agent is uninstalled"
fi
