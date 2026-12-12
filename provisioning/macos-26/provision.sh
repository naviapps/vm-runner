#!/bin/bash
# Run inside a new, owned macOS guest. Inputs are staged by the host builder.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset DEVELOPER_DIR
umask 022

die() {
  printf '%s\n' "$*" >&2
  exit 1
}
absolute() { [[ $1 == /* ]] || die "Expected an absolute path: $1"; }
unused() { [[ ! -e $1 && ! -L $1 ]] || die "Already exists: $1"; }

script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
if [[ ${1:-} == verify && $# == 2 ]]; then
  absolute "$2"
  exec "$2/python/bin/python3" -I -B "$2/verify_tools.py" verify "$2"
fi
[[ ${1:-} == install && $# == 3 ]] || die \
  'Usage: provision.sh install /payload /guest/tools; provision.sh verify /guest/tools'
payload=$2
root=$3
absolute "$payload"
absolute "$root"
[[ $(uname -s) == Darwin && $(uname -m) == arm64 && $(id -u) != 0 && $(sysctl -n hw.model) == VirtualMac* ]] ||
  die 'Run as the user of an Apple Silicon macOS VM.'
unused "$root"
sudo -n true || die 'The guest user needs noninteractive sudo during image construction.'

# macOS asks for the logged-in admin credential even with passwordless sudo.
# Give the Apple tool a private terminal and never print its conversation.
printf '%s\n' 'Authorizing unattended UI automation inside the guest.'
# Expect runs Tcl, which expands its own variables.
# shellcheck disable=SC2016
/usr/bin/expect -c '
  set timeout 45
  log_user 0
  if {[gets stdin password] != 32} { exit 1 }
  spawn -noecho /usr/bin/automationmodetool enable-automationmode-without-authentication
  expect {
    -nocase "password" {
      if {![info exists password]} { exit 1 }
      send -- "$password\r"
      unset password
      exp_continue -continue_timer
    }
    timeout { exit 1 }
    eof {}
  }
  exit [lindex [wait] 3]
' || die 'Could not authorize guest UI automation.'
[[ $(/usr/bin/automationmodetool) == *'DOES NOT REQUIRE user authentication'* ]] ||
  die 'The guest still requires interactive UI automation authorization.'

assets="$payload/assets"
runtime_lock="$payload/runtime-inputs.toml"
base_lock="$payload/base-inputs.toml"
# Authenticate the standalone interpreter before running it to parse the TOML locks.
python_sha=$(awk -F '"' '/^\[macos-26\.python\]$/ { selected=1; next } /^\[/ { selected=0 } selected && /^sha256 = "/ { print $2 }' "$runtime_lock")
[[ -f $assets/python && ! -L $assets/python ]] || die 'Missing Python archive.'
[[ $python_sha =~ ^[0-9a-f]{64}$ && $(shasum -a 256 <"$assets/python") == "$python_sha  -" ]] || die 'Python archive checksum mismatch.'

scratch=$(mktemp -d "${TMPDIR:-/tmp}/vm-runner-macos-provision.XXXXXXXX")
trap 'find "$scratch" -depth -delete' EXIT
tar -xf "$assets/python" -C "$scratch"
py="$scratch/python/bin/python3"
helper="$script_dir/verify_tools.py"
pins=$("$py" -I -B "$helper" preflight "$assets" "$base_lock" "$runtime_lock")
read -r xcode_version mise_version <<<"$pins"
xcode_dest="/Applications/Xcode_${xcode_version}.app"
mise_prefix="/opt/homebrew/Cellar/mise/$mise_version"
unused "$xcode_dest"
unused "$mise_prefix"
unused /opt/homebrew/bin/mise

printf '%s\n' 'Expanding the Xcode archive inside the guest.'
xip="$payload/Xcode.xip"
zip="$payload/Xcode.zip"
if [[ -f $xip && ! -L $xip && ! -e $zip && ! -L $zip ]]; then
  (cd "$scratch" && /usr/bin/xip --expand "$xip")
  xcode_src="$scratch/Xcode.app"
elif [[ -f $zip && ! -L $zip && ! -e $xip && ! -L $xip ]]; then
  /usr/bin/ditto -x -k "$zip" "$scratch/xcode"
  bundles=("$scratch/xcode/"*.app)
  [[ ${#bundles[@]} == 1 && -d ${bundles[0]} && ! -L ${bundles[0]} ]] ||
    die 'Expected one Xcode application in the expanded ZIP.'
  xcode_src=${bundles[0]}
else
  die 'Expected exactly one Xcode ZIP or XIP in the payload.'
fi
"$py" -I -B "$helper" xcode "$xcode_src" "$base_lock"
sudo -n mv -- "$xcode_src" "$xcode_dest"
sudo -n chown -R root:wheel "$xcode_dest"
sudo -n xcode-select --switch "$xcode_dest/Contents/Developer"
# Install required system components. Do not download any simulator platforms.
printf '%s\n' 'Installing the verified Xcode and running first launch.'
xcodebuild="$xcode_dest/Contents/Developer/usr/bin/xcodebuild"
sudo -n "$xcodebuild" -license accept
sudo -n "$xcodebuild" -runFirstLaunch

mkdir -m 0755 -- "$root"
mv -- "$scratch/python" "$root/python"
mkdir -- "$root/node" "$root/dotnet" "$root/rust" "$root/cargo-home"
tar -xf "$assets/node" --strip-components=1 -C "$root/node"
tar -xf "$assets/dotnet" -C "$root/dotnet"
for component in rustc cargo rust-std clippy rustfmt; do
  mkdir -- "$scratch/component"
  tar -xf "$assets/$component" --strip-components=1 -C "$scratch/component"
  "$scratch/component/install.sh" --prefix="$root/rust" --disable-ldconfig
  find "$scratch/component" -depth -delete
done

mise_file="mise/$mise_version/bin/mise"
tar -xf "$assets/mise" -C "$scratch" "$mise_file"
sudo -n install -d -m 0755 "$mise_prefix/bin" /opt/homebrew/bin
sudo -n install -m 0755 "$scratch/$mise_file" "$mise_prefix/bin/mise"
sudo -n ln -s "$mise_prefix/bin/mise" /opt/homebrew/bin/mise

install -m 0644 "$base_lock" "$runtime_lock" "$helper" "$script_dir/provision.sh" "$root/"
"$root/python/bin/python3" -I -B "$root/verify_tools.py" record "$root"
