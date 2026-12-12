#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077

die() {
  printf '%s\n' "$*" >&2
  exit 1
}
[[ $(id -un) == admin && $(uname -m) == arm64 && $(sysctl -n hw.model) == VirtualMac* ]] ||
  die 'Expected the dedicated Apple Silicon VM user'
IFS= read -r password
[[ $password =~ ^[a-f0-9]{32}$ ]] || die 'Missing one-build guest credential'
setup_sudo() { printf '%s\n' "$password" | sudo -S -p '' "$@"; }

payload='/Volumes/My Shared Files/payload'
archive="$payload/assets/tart-guest-agent-darwin-all.tar.gz"
for ((attempt = 0; attempt < 45; attempt++)); do
  [[ -f "$archive" ]] && break
  sleep 2
done
[[ -f "$archive" ]] || die 'The staged read-only Tart payload did not mount'
lock="$payload/base-inputs.toml"
build=$(awk -F '"' '/^\[macos\]$/ { s=1; next } /^\[/ { s=0 } s && /^build = "/ { print $2 }' "$lock")
[[ $build =~ ^26[A-Z][0-9]+[a-z]?$ && $(sw_vers -buildVersion) == "$build" ]] ||
  die 'Unexpected macOS build'
[[ $(stat -f %Su /dev/console) == admin ]] ||
  die 'Native provisioning did not log the guest user into the console'

agent_sha=$(awk -F '"' '/^\[guest_agent\]$/ { s=1; next } /^\[/ { s=0 } s && /^sha256 = "/ { print $2 }' "$lock")
[[ $agent_sha =~ ^[a-f0-9]{64}$ && $(shasum -a 256 <"$archive") == "$agent_sha  -" ]] ||
  die 'Tart Guest Agent archive checksum mismatch'

scratch=$(mktemp -d)
sudoers=/private/etc/sudoers.d/vm-runner-tart
temporary_rule=0
cleanup() {
  if [[ $temporary_rule == 1 ]]; then
    sudo -n rm -f -- "$sudoers"
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

# Disable future SSH and Screen Sharing starts; this SSH connection stays open.
setup_sudo launchctl disable system/com.openssh.sshd
setup_sudo launchctl disable system/com.apple.screensharing
printf 'admin ALL=(root) NOPASSWD: ALL\n' >"$scratch/sudoers"
setup_sudo visudo -cf "$scratch/sudoers"
setup_sudo install -o root -g wheel -m 0440 "$scratch/sudoers" "$sudoers"
temporary_rule=1

tar -xOzf "$archive" tart-guest-agent >"$scratch/tart-guest-agent"
sudo -n install -d -o root -g wheel -m 0755 /usr/local/bin
sudo -n install -o root -g wheel -m 0755 "$scratch/tart-guest-agent" /usr/local/bin/tart-guest-agent
plutil -lint "$payload/tart-guest-agent.plist"
sudo -n install -o root -g wheel -m 0644 "$payload/tart-guest-agent.plist" \
  /Library/LaunchAgents/org.cirruslabs.tart-guest-agent.plist
sudo -n pmset -a sleep 0 displaysleep 0
defaults -currentHost write com.apple.screensaver idleTime -int 0
printf '%s\n' "$password" | /bin/bash "$payload/provision.sh" install "$payload" /Users/admin/navi-ci-tools
unset password

printf 'admin ALL=(root) NOPASSWD: /sbin/shutdown -h now\n' >"$scratch/sudoers"
sudo -n visudo -cf "$scratch/sudoers"
sudo -n install -o root -g wheel -m 0440 "$scratch/sudoers" "$sudoers"
temporary_rule=0
printf '%s\n' VM_RUNNER_MACOS_27_PROVISIONED
sudo -n /sbin/shutdown -h now
