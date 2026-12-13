#!/usr/bin/env bash
# Read the ELF requirements, not the builder's libc or the appended scanners.
# Packed relative relocations require glibc 2.36 even without a 2.36 symbol.
set -euo pipefail
minimum=$(
    LC_ALL=C readelf --wide --version-info "$1" |
        sed -nE '
            s/.*Name: GLIBC_([0-9]+(\.[0-9]+)+) .*/\1/p
            s/.*Name: GLIBC_ABI_DT_RELR .*/2.36/p
        ' | sort -V | tail -n1
)
echo "${minimum:?no glibc requirement found in $1}"
