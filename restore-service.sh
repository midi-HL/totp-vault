#!/usr/bin/env bash
# Trusted root-owned copy, restored by the host sysbootstrap hook.
set -euo pipefail
umask 077
readonly root=/home/hatch/.local/state/totp-vault
readonly system="$root/system"
readonly data="$root/data"
readonly keys="$root/keys"
readonly binary="$system/totp-vault"
readonly unit="$system/totp-vault.service"
readonly bootunit="$system/totp-vault-bootstrap.service"
readonly marker="$root/storage-state"
readonly service_unit=/etc/systemd/system/totp-vault.service
readonly bootstrap_unit=/etc/systemd/system/totp-vault-bootstrap.service

fail() { echo "totp-vault restore: $1" >&2; exit 1; }
mountpoint -q /home/hatch || fail 'persistent home mount is not available'
for d in /home/hatch /home/hatch/.local /home/hatch/.local/state "$root"; do
  [[ -d "$d" && ! -L "$d" && $(stat -c '%u' "$d") == 0 ]] || fail 'persistent parent directory is missing or unsafe'
done
[[ $(stat -c '%u:%g:%a' "$root") == 0:0:700 ]] || fail 'persistent root ownership or mode is unsafe'
[[ -d $system && ! -L $system && $(stat -c '%u:%g:%a' "$system") == 0:0:700 ]] || fail 'system directory ownership or mode is unsafe'
[[ -f "$binary" && ! -L "$binary" ]] || fail 'persistent executable is missing'
[[ $(stat -c '%u:%g:%a' "$binary") == 0:0:755 ]] || fail 'persistent executable ownership or mode is unsafe'
[[ -f "$unit" && ! -L "$unit" && $(stat -c '%u:%g:%a' "$unit") == 0:0:644 ]] || fail 'persistent service unit is missing or unsafe'
[[ -f "$bootunit" && ! -L "$bootunit" && $(stat -c '%u:%g:%a' "$bootunit") == 0:0:644 ]] || fail 'persistent bootstrap unit is missing or unsafe'
[[ -f "$marker" && ! -L "$marker" ]] || fail 'storage initialization marker is missing'
[[ $(stat -c '%u:%g:%a' "$marker") == 0:0:600 ]] || fail 'storage marker ownership or mode is unsafe'
[[ -d "$data" && ! -L "$data" && -d "$keys" && ! -L "$keys" ]] || fail 'persistent data directories are missing or unsafe'
for d in "$data" "$keys"; do [[ $(stat -c '%a' "$d") == 700 ]] || fail 'data directory mode is unsafe'; done

state=$(cat "$marker")
case "$state" in
  provisioning-v1|ready-v1) ;;
  *) fail 'unknown storage marker; refusing to initialize or replace data' ;;
esac

db="$data/vault.enc"
key="$keys/master.key"
setup="$keys/setup.txt"
account="$system/persistent-account.sh"
[[ -f $account && ! -L $account && $(stat -c '%u:%g:%a' "$account") == 0:0:700 ]] || fail 'account helper is missing or unsafe'
"$account"
[[ $(stat -c '%u:%g:%a' "$data") == "$(id -u totp-vault):$(id -g totp-vault):700" ]] || fail 'data directory ownership or mode is unsafe'
[[ $(stat -c '%u:%g:%a' "$keys") == "$(id -u totp-vault):$(id -g totp-vault):700" ]] || fail 'key directory ownership or mode is unsafe'
if [[ -e $data/vault.lock || -L $data/vault.lock ]]; then
  [[ -f $data/vault.lock && ! -L $data/vault.lock && $(stat -c '%u:%g:%a' "$data/vault.lock") == "$(id -u totp-vault):$(id -g totp-vault):600" ]] || fail 'unsafe vault lock'
fi

if [[ "$state" == provisioning-v1 && ! -e "$db" && ! -L "$db" ]]; then
  # The first pairing code is only displayed after the encrypted database has
  # been committed and the server starts. With no database, interrupted key,
  # setup or atomic-write temp files are therefore unexposed and contain no
  # user records. Remove only private regular files owned by this service.
  remove_unexposed_file() {
    local path=$1
    [[ -e "$path" || -L "$path" ]] || return 0
    [[ -f "$path" && ! -L "$path" && $(stat -c '%u:%g:%a' "$path") == "$(id -u totp-vault):$(id -g totp-vault):600" ]] || fail 'partial initialization contains an unsafe file'
    rm -- "$path"
  }
  remove_unexposed_file "$key"
  remove_unexposed_file "$setup"
  shopt -s nullglob
  for path in "$data"/.write-* "$keys"/.write-*; do
    remove_unexposed_file "$path"
  done
  shopt -u nullglob
  sync -f "$data"
  sync -f "$keys"
fi

has_db=0; [[ -e "$db" || -L "$db" ]] && has_db=1
has_key=0; [[ -e "$key" || -L "$key" ]] && has_key=1
has_setup=0; [[ -e "$setup" || -L "$setup" ]] && has_setup=1
if [[ "$state" == ready-v1 || $has_db == 1 ]]; then
  [[ $has_db == 1 && $has_key == 1 && -f "$db" && ! -L "$db" && -f "$key" && ! -L "$key" ]] || fail 'vault files are incomplete; restore the original database and master key together'
  [[ $(stat -c '%u:%g:%a' "$db") == "$(id -u totp-vault):$(id -g totp-vault):600" ]] || fail 'database ownership or mode is unsafe'
  [[ $(stat -c '%u:%g:%a' "$key") == "$(id -u totp-vault):$(id -g totp-vault):600" ]] || fail 'master key ownership or mode is unsafe'
  if [[ $has_setup == 1 ]]; then
    [[ -f "$setup" && ! -L "$setup" && $(stat -c '%u:%g:%a' "$setup") == "$(id -u totp-vault):$(id -g totp-vault):600" ]] || fail 'pairing file ownership or mode is unsafe'
  fi
else
  # Only an empty provisioning database may proceed to fresh initialization.
  [[ $has_key == 0 && $has_setup == 0 ]] || fail 'incomplete initialization was not safely cleared'
fi

[[ -d /usr/local/lib && ! -L /usr/local/lib ]] || fail 'system library directory is missing or unsafe'
if [[ -e /usr/local/lib/totp-vault || -L /usr/local/lib/totp-vault ]]; then
  [[ -d /usr/local/lib/totp-vault && ! -L /usr/local/lib/totp-vault && $(stat -c '%u:%g:%a' /usr/local/lib/totp-vault) == 0:0:755 ]] || fail 'system binary directory is unsafe'
fi
[[ -f "$service_unit" && ! -L "$service_unit" ]] || fail 'service unit was not restored by sysbootstrap'
[[ -f "$bootstrap_unit" && ! -L "$bootstrap_unit" ]] || fail 'bootstrap unit was not restored by sysbootstrap'
cmp -s "$unit" "$service_unit" || fail 'system service unit differs from the persistent recovery copy'
cmp -s "$bootunit" "$bootstrap_unit" || fail 'system bootstrap unit differs from the persistent recovery copy'

runtime=/usr/local/lib/totp-vault/totp-vault
if [[ ! -f $runtime || -L $runtime || $(stat -c '%u:%g:%a' "$runtime") != 0:0:755 ]] || ! cmp -s "$binary" "$runtime"; then
  install -d -o root -g root -m 0755 /usr/local/lib/totp-vault
  temp=$(mktemp "$runtime.XXXXXXXX")
  install -o root -g root -m 0755 "$binary" "$temp"
  mv -fT "$temp" "$runtime"
fi
if [[ "$state" == provisioning-v1 ]]; then
  # systemd exposes only these two directories inside the helper's private
  # mount namespace. The service user cannot traverse the 0700 root directory.
  init_data=/run/totp-vault-init-data
  init_keys=/run/totp-vault-init-keys
  [[ -d $init_data && ! -L $init_data && $(stat -c '%d:%i' "$init_data") == "$(stat -c '%d:%i' "$data")" ]] || fail 'missing private data mount'
  [[ -d $init_keys && ! -L $init_keys && $(stat -c '%d:%i' "$init_keys") == "$(stat -c '%d:%i' "$keys")" ]] || fail 'missing private key mount'
  args=(-init-only -data "$init_data" -keys "$init_keys")
  if (( has_db )); then args+=(-require-existing); fi
  setpriv --reuid=totp-vault --regid=totp-vault --clear-groups --no-new-privs "$runtime" "${args[@]}"
  [[ -s "$db" && -s "$key" ]] || fail 'vault initialization is incomplete; refusing to mark storage ready'
  [[ $(stat -c '%u:%g:%a' "$db") == "$(id -u totp-vault):$(id -g totp-vault):600" ]] || fail 'new database ownership or mode is unsafe'
  [[ $(stat -c '%u:%g:%a' "$key") == "$(id -u totp-vault):$(id -g totp-vault):600" ]] || fail 'master key ownership or mode is unsafe'
  if [[ ! -f "$setup" || -L "$setup" ]]; then fail 'initial pairing code was not created'; fi
  [[ $(stat -c '%u:%g:%a' "$setup") == "$(id -u totp-vault):$(id -g totp-vault):600" ]] || fail 'pairing file ownership or mode is unsafe'
  state_tmp="$root/.storage-state-$$"
  printf '%s\n' 'ready-v1' > "$state_tmp"
  chown root:root "$state_tmp"
  chmod 0600 "$state_tmp"
  sync -f "$state_tmp"
  mv -f "$state_tmp" "$marker"
  sync -f "$root"
fi

echo 'totp-vault restore: persistent storage verified'
