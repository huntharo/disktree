#!/usr/bin/env bash
# Exercise the actual release files on their native runner before upload.
set -euo pipefail
export LC_ALL=C
target_dir=${CARGO_TARGET_DIR:-target}
binary="$target_dir/portable/disktree"
glibc=$(packaging/linux/glibc.sh "$binary")
out=$(realpath "${1:?pass the package directory}")
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
test "${VERSION:-$version}" = "$version"
arch=${ARCH:-$(uname -m)}
test "$(uname -m)" = "$arch"
case "$arch" in
    x86_64) stable=x64; deb_arch=amd64; machine=X86-64 ;;
    aarch64) stable=arm64; deb_arch=arm64; machine=AArch64 ;;
    *) exit 1 ;;
esac
name="disktree-$version-$arch-linux"
alias_name="disktree-linux-$stable"
(
    cd "$out"
    sha256sum "$name.tar.gz" | diff - "$name.tar.gz.sha256"
    sha256sum -c "$alias_name-SHA256SUMS"
    for ext in deb rpm pacman tar.gz; do
        cmp "$name.$ext" "$alias_name.$ext"
        sha256sum "$name.$ext" "$alias_name.$ext"
    done | diff - "$alias_name-SHA256SUMS"
)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
deb="$out/$name.deb"
test "$(dpkg-deb -f "$deb" Package)" = disktree
test "$(dpkg-deb -f "$deb" Architecture)" = "$deb_arch"
test "$(dpkg-deb -f "$deb" Version)" = "$version-1"
dpkg-deb -f "$deb" Depends | grep -w libvulkan1
dpkg-deb -f "$deb" Depends | grep -F "libc6 (>= $glibc)"
dpkg-deb -x "$deb" "$work/deb"

rpm_file="$out/$name.rpm"
rpm_query() {
    rpm --dbpath "$work/rpmdb" -qp "$@" "$rpm_file"
}
test "$(rpm_query --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}')" = \
    "disktree $version-1 $arch"
rpm_query --requires | grep -Fx vulkan-loader
rpm_query --requires | grep -Fx "glibc >= $glibc"
mkdir "$work/rpm" "$work/pacman"
bsdtar -xf "$rpm_file" -C "$work/rpm"
bsdtar -xf "$out/$name.pacman" -C "$work/pacman"
info="$work/pacman/.PKGINFO"
grep -Fx "pkgname = disktree" "$info"
grep -Fx "pkgver = $version-1" "$info"
grep -Fx "arch = $arch" "$info"
grep -Fx "depend = vulkan-icd-loader" "$info"
grep -Fx "depend = glibc>=$glibc" "$info"

check_install() {
    local prefix=$1 bindir=$2
    local bin="$prefix/bin/disktree"
    local desktop="$prefix/share/applications/disktree.desktop"
    cmp "$binary" "$bin"
    test -x "$bin"
    readelf -h "$bin" | grep -F "Machine:" | grep -F "$machine"
    "$bin" --help | grep -F 'usage: disktree'
    desktop-file-validate "$desktop"
    grep -Fx "Exec=$bindir/disktree %f" "$desktop"
    grep -Fx "Exec=$bindir/disktree --disk" "$desktop"
    grep -Fx "X-AppVersion=$version" "$desktop"
    grep -Fx 'Icon=disktree' "$desktop"
    local icons="$prefix/share/icons/hicolor/scalable/apps"
    cmp assets/disktree.svg "$icons/disktree.svg"
}
for format in deb rpm pacman; do
    check_install "$work/$format/usr" /usr/bin
    cmp LICENSE "$work/$format/usr/share/licenses/disktree/LICENSE"
done

tar -xzf "$out/$name.tar.gz" -C "$work"
cmp README.md "$work/$name/README.md"
cmp LICENSE "$work/$name/LICENSE"
# Never let exported make/install overrides escape the temporary prefix.
unset BINDIR APPDIR ICONDIR
PREFIX="$work/local" PATH="$work/local/bin:$PATH" "$work/$name/install.sh"
check_install "$work/local" "$work/local/bin"

# All four installations are byte-identical. Verify the trailer once against
# the actual static binaries built by xtask, including the foreign target.
for target in x86_64 aarch64; do
    "$work/local/bin/disktree" extract-scanner "$target" "$work/$target"
    scanner="$target_dir/$target-unknown-linux-musl/release/disktree-scan"
    cmp "$scanner" "$work/$target"
    readelf -l "$work/$target" > "$work/headers"
    if grep -w INTERP "$work/headers"; then
        echo "$target scanner needs a dynamic loader" >&2
        exit 1
    fi
done
