#!/usr/bin/env bash
# Run from the repository root after cargo xtask portable.
set -euo pipefail
umask 022
out=${1:?pass a new output directory}
target_dir=${CARGO_TARGET_DIR:-target}
arch=$(uname -m)
case "$arch" in
    x86_64) stable=x64; DEB_ARCH=amd64 ;;
    aarch64) stable=arm64; DEB_ARCH=arm64 ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
name="disktree-${VERSION:?}-$arch-linux"
alias_name="disktree-linux-$stable"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Keep the original archive layout and installer for existing downloaders.
mkdir "$work/$name"
cp "$target_dir/portable/disktree" packaging/install.sh \
    packaging/disktree.desktop.in assets/disktree.svg README.md LICENSE \
    "$work/$name/"
echo "$VERSION" > "$work/$name/VERSION"
GLIBC_MIN=$(packaging/linux/glibc.sh "$work/$name/disktree")
mkdir "$out"
tar -C "$work" -czf "$out/$name.tar.gz" "$name"

config="$PWD/packaging/linux/nfpm.yaml"
out=$(realpath "$out")
cd "$work/$name"
sed -e 's|@BINDIR@|/usr/bin|' -e "s|@VERSION@|$VERSION|" \
    disktree.desktop.in > disktree.desktop
export DEB_ARCH VERSION GLIBC_MIN
for format in deb rpm pacman; do
    nfpm package --config "$config" \
        --packager "${format/pacman/archlinux}" --target "$out/$name.$format"
done

cd "$out"
sha256sum "$name.tar.gz" > "$name.tar.gz.sha256"
for format in deb rpm pacman tar.gz; do
    cp "$name.$format" "$alias_name.$format"
    sha256sum "$name.$format" "$alias_name.$format"
done > "$alias_name-SHA256SUMS"
