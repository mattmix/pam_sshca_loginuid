#!/bin/sh
# Builds an RPM for Rocky Linux, in containers, and tests logins with the module
# that it installs.
#
#   scripts/build-rpm.sh          # Rocky 8, 9 and 10
#   scripts/build-rpm.sh 9        # just one
#
# The packages are left in dist/rpm/. They are for the kind of processor that
# this runs on.
set -eu
cd "$(dirname "$0")/.."

mkdir -p dist/rpm
for release in ${*:-8 9 10}; do
    image=pam-sshca-loginuid-test:rocky$release
    echo "=== Rocky Linux $release"
    docker build --quiet --build-arg ROCKY="$release" --tag "$image" docker
    docker run --rm --volume "$PWD:/src:ro" \
        --volume "$PWD/dist/rpm:/dist" \
        --volume pam-sshca-loginuid-cargo:/root/.cargo \
        "$image" sh -euc '
            top=/root/rpmbuild
            name=pam_sshca_loginuid
            mkdir -p $top/SOURCES $top/SPECS "$name"
            cp -r /src/Cargo.* /src/LICENSE-* /src/README.md /src/docs /src/src \
                /src/tests "$name"
            tar -czf "$top/SOURCES/$name.tar.gz" "$name"
            # RPM does not allow a dash in a version, and sorts ~ before the
            # final release.
            version=$(sed -n "s/^version = \"\(.*\)\"/\1/p" /src/Cargo.toml | tr - "~")
            sed "s/@VERSION@/$version/" "/src/packaging/$name.spec" > "$top/SPECS/$name.spec"

            rpmbuild -bb "$top/SPECS/$name.spec"
            package=$(echo "$top"/RPMS/*/*.rpm)
            dnf install -y "$package"
            rpm -V "$name"
            rpm -qlp "$package"

            # The test installs the module that it is given.
            cp "$(rpm -ql "$name" | grep "\.so$")" .
            /src/scripts/test-logins.sh "$PWD/$name.so"
            cp "$package" /dist
        '
done
