#!/bin/bash
# Makes an Android device of this host boot when it gets power (README.md#power-on-with-the-charger): a device that ran
# flat on a weak USB port or after a power cut starts again by itself once the charger brings it back, instead of
# waiting on its charging screen. The bootloader decides it, not Android or MDM: the device reboots into its
# bootloader (fastboot), gets the setting and boots again, out of adb for about a minute.
#   android/autoboot.sh <serial> on|off
# Google Pixel: "fastboot oem off-mode-charge 0" (on) or 1 (off), the default of the Pixel 6 and newer is on already.
# Other bootloaders are refused unless FORCE=true (the same OEM command, if they have it). Samsung has no fastboot:
# only its Knox policy "Set Power ON when connected to power source" does it. ADB is the adb command (e.g. "adb -H
# host"), FASTBOOT the fastboot command; the host needs the USB permissions of the bootloader too (its udev rules).
set -euo pipefail

serial="${1:?usage: android/autoboot.sh <serial> on|off}"
mode="${2:?usage: android/autoboot.sh <serial> on|off}"
read -r -a adb_cmd <<< "${ADB:-adb}"
read -r -a fastboot_cmd <<< "${FASTBOOT:-fastboot}"

case "$mode" in
on) value=0 ;;
off) value=1 ;;
*)
  echo "autoboot: the mode is on or off, not ${mode}" >&2
  exit 1
  ;;
esac

adb_s() { "${adb_cmd[@]}" -s "$serial" "$@"; }
fastboot_s() { "${fastboot_cmd[@]}" -s "$serial" "$@"; }

# wait_adb <seconds>: until the device is back in Android
wait_adb() {
  local i
  for ((i = 0; i < $1; i++)); do
    [[ "$(adb_s get-state 2> /dev/null)" == device ]] && return 0
    sleep 1
  done
  return 1
}

# wait_fastboot <seconds>: until the device is in its bootloader
wait_fastboot() {
  local i
  for ((i = 0; i < $1; i++)); do
    grep -qx "$serial" < <("${fastboot_cmd[@]}" devices 2> /dev/null | awk '{print $1}') && return 0
    sleep 1
  done
  return 1
}

command -v "${fastboot_cmd[0]}" > /dev/null || {
  echo "autoboot: no ${fastboot_cmd[0]} on this host (the platform tools of Android)" >&2
  exit 1
}
[[ "$(adb_s get-state 2> /dev/null)" == device ]] || {
  echo "autoboot: ${serial} is not an adb device of this host (adb devices)" >&2
  exit 1
}
maker="$(adb_s shell getprop ro.product.manufacturer | tr -d '\r')"
model="$(adb_s shell getprop ro.product.model | tr -d '\r')"
if [[ "$maker" != "Google" && "${FORCE:-}" != "true" ]]; then
  echo "autoboot: ${serial} is a ${maker} ${model}: the command is the one of the Google bootloader (FORCE=true tries it;" \
    "Samsung: the Knox policy only)" >&2
  exit 1
fi

echo "autoboot: ${serial} (${maker} ${model}) reboots into its bootloader"
adb_s reboot bootloader
wait_fastboot 90 || {
  echo "autoboot: ${serial} did not come up in fastboot (the USB permissions of the bootloader?); it stays there or" \
    "boots by itself" >&2
  exit 1
}
status=0
answer="$(fastboot_s oem off-mode-charge "$value" 2>&1)" || status=$?
# the device boots back in any case
fastboot_s reboot > /dev/null 2>&1 || true
if [[ "$status" -ne 0 || "$answer" =~ (FAILED|nknown|not allowed) ]]; then
  echo "autoboot: the bootloader refused off-mode-charge ${value}: ${answer//$'\n'/ }" >&2
  exit 1
fi
echo "autoboot: ${serial} boots with the power: ${mode}; it reboots into Android now"
wait_adb 300 || {
  echo "autoboot: ${serial} is not back in adb after 5 minutes" >&2
  exit 1
}
