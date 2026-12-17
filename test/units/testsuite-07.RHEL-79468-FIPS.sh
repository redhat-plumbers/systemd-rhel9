#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# For RHEL-79468.

fips_enabled="$(mktemp)"

cleanup() {
    set +e

    umount /proc/sys/crypto/fips_enabled
    rm -f "${fips_enabled}"
}

trap cleanup EXIT

echo 1 > "${fips_enabled}"
mount -o ro,bind "${fips_enabled}" /proc/sys/crypto/fips_enabled

# shellcheck disable=SC2016
systemd-run --wait -p ProtectKernelTunables=yes -p ProtectControlGroups=yes sh -c '[[ $(cat /proc/sys/crypto/fips_enabled) == 1 ]]'
