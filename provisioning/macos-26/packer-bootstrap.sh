#!/bin/bash
set -euo pipefail
umask 077

die() {
  printf '%s\n' "$*" >&2
  exit 1
}

[[ $(/usr/bin/id -un) == admin ]] || die 'Expected the dedicated admin guest user'
[[ ${VM_RUNNER_SETUP_PASSWORD:-} =~ ^[a-f0-9]{32}$ ]] || die 'Expected a per-build setup password'
[[ $(/usr/bin/sw_vers -buildVersion) == 25G83 ]] || die 'Unexpected macOS build'
password=$VM_RUNNER_SETUP_PASSWORD
unset VM_RUNNER_SETUP_PASSWORD

# Prompt validation on stdin avoids passing the password to sudo as an argument.
printf '%s\n' "$password" | /usr/bin/sudo -S -p '' -v

scratch=$(/usr/bin/mktemp -d)
trap '/bin/rm -rf -- "$scratch"' EXIT
payload='/Volumes/My Shared Files/payload'
agent_archive="$payload/assets/tart-guest-agent-darwin-all.tar.gz"

for ((attempt = 0; attempt < 45; attempt++)); do
  [[ -f "$agent_archive" ]] && break
  /bin/sleep 2
done
[[ -f "$agent_archive" ]] || die 'Read-only Packer payload did not mount'
agent_sha=$(/usr/bin/awk -F '"' '
    /^\[guest_agent\]$/ { section=1; next }
    /^\[/ { section=0 }
    section && /^sha256 = "/ { print $2 }
' "$payload/base-inputs.toml")
[[ $agent_sha =~ ^[0-9a-f]{64}$ ]] || die 'Missing Tart Guest Agent archive checksum'
actual=$(/usr/bin/shasum -a 256 "$agent_archive")
[[ ${actual%% *} == "$agent_sha" ]] || die 'Tart Guest Agent archive checksum mismatch'
/usr/bin/tar -xOzf "$agent_archive" tart-guest-agent >"$scratch/tart-guest-agent"
/usr/bin/sudo /usr/bin/install -d -o root -g wheel -m 0755 /usr/local/bin
/usr/bin/sudo /usr/bin/install -o root -g wheel -m 0755 \
  "$scratch/tart-guest-agent" /usr/local/bin/tart-guest-agent

/usr/bin/plutil -lint "$payload/tart-guest-agent.plist"
/usr/bin/sudo /usr/bin/install -o root -g wheel -m 0644 "$payload/tart-guest-agent.plist" \
  /Library/LaunchAgents/org.cirruslabs.tart-guest-agent.plist

/usr/bin/sudo /usr/bin/pmset -a sleep 0 displaysleep 0
/usr/bin/sudo /usr/bin/defaults write /Library/Preferences/com.apple.screensaver loginWindowIdleTime -int 0
/usr/bin/defaults -currentHost write com.apple.screensaver idleTime -int 0

sudoers=/private/etc/sudoers.d/vm-runner-tart
set_sudo_rule() {
  printf 'admin ALL=(root) NOPASSWD: %s\n' "$1" >"$scratch/sudoers"
  /usr/bin/sudo /usr/sbin/visudo -cf "$scratch/sudoers"
  /usr/bin/sudo /usr/bin/install -o root -g wheel -m 0440 "$scratch/sudoers" "$sudoers"
}

set_sudo_rule ALL
tools_root=/Users/admin/navi-ci-tools
printf '%s\n' "$password" | /bin/bash "$payload/provision.sh" install "$payload" "$tools_root"

# Tahoe's loginwindow needs the credential file as well as the auto-login user.
# Follow the pinned upstream Tahoe template using this build's random password.
[[ $(/usr/bin/sudo -n /usr/bin/fdesetup isactive) == false ]] || die 'Guest auto-login requires FileVault off'
printf '%s\n' "$password" | "$tools_root/python/bin/python3" -I -B -c '
import re
import sys

credential = sys.stdin.buffer.read(34)
if not re.fullmatch(rb"[a-f0-9]{32}\n", credential):
    raise SystemExit("Invalid generated guest credential")
raw = credential[:-1]
raw = raw.ljust((len(raw) // 12 + 1) * 12, b"\x00")
key = bytes.fromhex("7d895223d2bcddeaa3b91f")  # Public loginwindow file format.
sys.stdout.buffer.write(bytes(byte ^ key[i % len(key)] for i, byte in enumerate(raw)))
' >"$scratch/kcpassword"
unset password
/usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 0600 "$scratch/kcpassword" /private/etc/kcpassword
/usr/bin/sudo -n /usr/bin/defaults write /Library/Preferences/com.apple.loginwindow autoLoginUser -string admin
[[ $(/usr/bin/sudo -n /usr/bin/stat -f '%u:%g:%Lp:%z' /private/etc/kcpassword) == 0:0:600:36 ]] ||
  die 'Guest auto-login credential file has unexpected metadata'
[[ $(/usr/bin/sudo -n /usr/bin/defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser) == admin ]] ||
  die 'Could not enable guest console login'

# Remote Login and Screen Sharing were used only during this build. Disabling
# the services for the next boot leaves Packer's live SSH connection available
# for its graceful guest shutdown.
/usr/bin/sudo /bin/launchctl disable system/com.openssh.sshd
/usr/bin/sudo /bin/launchctl disable system/com.apple.screensharing
set_sudo_rule '/sbin/shutdown -h now'
/usr/bin/sudo -n -l /sbin/shutdown -h now
