#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <functional-suite-id|down>" >&2
  exit 2
fi

suite="$1"
case "$suite" in
  upgrade|s3|kms|tier|storage|heal|pool|security|replication|fault-tolerance|table|validation-cases|scanner-all-in-one|performance|scanner-perf-gate|scanner-weekly-matrix|scanner-monthly-soak) ;;
  down) ;;
  *)
    echo "Unsupported fleet action or suite: ${suite}" >&2
    exit 2
    ;;
esac

resource_group="RUSTFS-PF-RG"
vmss_name="RustFS-PF"
capacity=4
if [[ "$suite" == down ]]; then
  sudo -n az account show --query id -o tsv >/dev/null
  sudo -n az vmss scale \
    --resource-group "$resource_group" \
    --name "$vmss_name" \
    --new-capacity 0
  deadline=$((SECONDS + 1800))
  while (( SECONDS < deadline )); do
    instance_json="$(sudo -n az vmss list-instances \
      --resource-group "$resource_group" \
      --name "$vmss_name" \
      --output json)"
    instance_count="$(python3 -c 'import json,sys; print(len(json.load(sys.stdin)))' <<< "$instance_json")"
    [[ "$instance_count" == 0 ]] && exit 0
    sleep 15
  done
  echo "PF VMSS did not scale to zero within 30 minutes" >&2
  exit 1
fi

iac_dir="${RUSTFS_IAC_DIR:-/data/rustfs/rustfs-iac}"
ip_list="${iac_dir}/ip_list.sh"
disk_playbook="${iac_dir}/ansible/disks-xfs.yml"
runner_home="${HOME:?runner HOME is not set}"
runner_user="$(id -un)"
runner_group="$(id -gn)"
ssh_user="${RUSTFS_SSH_USER:-azureuser}"
cleanup_before="${CLEANUP_BEFORE:-true}"
expected_nodes=(vm000 vm001 vm002 vm003)
read -r -a configured_nodes <<< "${RUSTFS_NODES:-vm000 vm001 vm002 vm003}"

[[ "$ssh_user" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]] || {
  echo "Invalid RUSTFS_SSH_USER" >&2
  exit 1
}
[[ "$cleanup_before" == true || "$cleanup_before" == false ]] || {
  echo "CLEANUP_BEFORE must be true or false" >&2
  exit 1
}
[[ "${configured_nodes[*]}" == "${expected_nodes[*]}" ]] || {
  echo "PF VMSS preparation requires RUSTFS_NODES='${expected_nodes[*]}'" >&2
  exit 1
}
[[ -d "$iac_dir" && -f "$ip_list" && -f "$disk_playbook" ]] || {
  echo "PF VMSS IaC files are missing under ${iac_dir}" >&2
  exit 1
}
[[ -r "${runner_home}/.ssh/id_ed25519" ]] || {
  echo "Runner SSH key is missing: ${runner_home}/.ssh/id_ed25519" >&2
  exit 1
}

source_resource_group='RESOURCE_GROUP="rustfs-zhigang-rg"'
source_vmss='VMSS_NAME="RustFSZhiGang"'
source_ssh_user='JUMPBOX_USER="azureuser"'
source_ssh_key='SSH_KEY_PATH="$HOME/.ssh/id_rsa_terraform"'
for source_line in "$source_resource_group" "$source_vmss"; do
  count="$(grep -Fxc -- "$source_line" "$ip_list" || true)"
  [[ "$count" == 1 ]] || {
    echo "Unexpected ip_list.sh configuration; refusing to run it as a different VMSS" >&2
    exit 1
  }
done
user_count="$(grep -Ec '^JUMPBOX_USER="azureuser"[[:space:]]*(#.*)?$' "$ip_list" || true)"
key_count="$(grep -Ec '^SSH_KEY_PATH="\$HOME/\.ssh/id_rsa_terraform"[[:space:]]*(#.*)?$' "$ip_list" || true)"
[[ "$user_count" == 1 && "$key_count" == 1 ]] || {
  echo "Unexpected ip_list.sh SSH configuration; refusing to alter its target" >&2
  exit 1
}

sudo -n az account show --query id -o tsv >/dev/null
sudo -n az vmss scale \
  --resource-group "$resource_group" \
  --name "$vmss_name" \
  --new-capacity "$capacity"

deadline=$((SECONDS + 1800))
while (( SECONDS < deadline )); do
  instance_json="$(sudo -n az vmss list-instances \
    --resource-group "$resource_group" \
    --name "$vmss_name" \
    --expand instanceView \
    --output json)"
  ready_count="$(python3 -c 'import json,sys; print(sum(x.get("provisioningState") == "Succeeded" for x in json.load(sys.stdin)))' <<< "$instance_json")"
  if [[ "$ready_count" == "$capacity" ]]; then
    break
  fi
  sleep 15
done
[[ "${ready_count:-0}" == "$capacity" ]] || {
  echo "VMSS did not reach ${capacity} succeeded instances within 30 minutes" >&2
  exit 1
}

temporary_ip_list="$(mktemp)"
trap 'rm -f -- "$temporary_ip_list"' EXIT
sed \
  -e "s|^${source_resource_group}$|RESOURCE_GROUP=\"${resource_group}\"|" \
  -e "s|^${source_vmss}$|VMSS_NAME=\"${vmss_name}\"|" \
  -e "s|^${source_ssh_user}|JUMPBOX_USER=\"${ssh_user}\"|" \
  -e "s|^${source_ssh_key}|SSH_KEY_PATH=\"\${HOME}/.ssh/id_ed25519\"|" \
  "$ip_list" > "$temporary_ip_list"

# Azure CLI is authenticated as root on the self-hosted runner; keep the
# generated SSH aliases in the runner account so the suite can use them.
sudo -n env HOME="$runner_home" AZURE_CONFIG_DIR=/root/.azure bash "$temporary_ip_list"
sudo -n chown "${runner_user}:${runner_group}" "${runner_home}/.ssh/config"
sudo -n chmod 600 "${runner_home}/.ssh/config"

ip_output="$(sudo -n az vmss nic list \
  --resource-group "$resource_group" \
  --vmss-name "$vmss_name" \
  --query "[].ipConfigurations[0].privateIPAddress" \
  --output tsv)"
mapfile -t private_ips <<< "$ip_output"
[[ "${#private_ips[@]}" == "$capacity" ]] || {
  echo "Expected ${capacity} VMSS private IPs, found ${#private_ips[@]}" >&2
  exit 1
}
for ip in "${private_ips[@]}"; do
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || {
    echo "Azure returned an invalid VMSS private IP" >&2
    exit 1
  }
done
[[ "$(printf '%s\n' "${private_ips[@]}" | sort -u | wc -l | tr -d ' ')" == "$capacity" ]] || {
  echo "VMSS returned duplicate private IPs" >&2
  exit 1
}
inventory_json="$(sudo -n ansible-inventory -i /etc/ansible/hosts --list --json)"
inventory_count="$(python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("testing", {}).get("hosts", [])))' <<< "$inventory_json")"
[[ "$inventory_count" == "$capacity" ]] || {
  echo "Ansible inventory does not contain exactly ${capacity} PF nodes" >&2
  exit 1
}

for ip in "${private_ips[@]}"; do
  ssh-keygen -R "$ip" -f "${runner_home}/.ssh/known_hosts"
done
for node in "${expected_nodes[@]}"; do
  ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new \
    "${ssh_user}@${node}" true
done

python3 scripts/functional_environment.py enter --suite "$suite"

if [[ "$cleanup_before" == true ]]; then
  sudo -n env ANSIBLE_HOST_KEY_CHECKING=False \
    ansible-playbook -i /etc/ansible/hosts "$disk_playbook"
else
  echo "Skipping disk formatting because CLEANUP_BEFORE=false"
fi
