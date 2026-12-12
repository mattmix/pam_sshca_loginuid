#!/bin/sh
# Runs every check on Rocky Linux, in containers: lint, unit tests, and logins
# through the real sshd with certificates from a real OpenBao.
#
#   scripts/test-rocky.sh          # Rocky 8, 9 and 10
#   scripts/test-rocky.sh 9        # just one
#
# The modules that were tested are left in dist/.
set -eu
cd "$(dirname "$0")/.."

for release in ${*:-8 9 10}; do
    image=pam-sshca-loginuid-test:rocky$release
    echo "=== Rocky Linux $release"
    docker build --quiet --build-arg ROCKY="$release" --tag "$image" docker
    mkdir -p "dist/rocky$release"
    # The sources are copied, not used in place, because file times on a shared
    # folder can be out of date, and then Cargo does not rebuild.
    docker run --rm --volume "$PWD:/src:ro" \
        --volume "$PWD/dist/rocky$release:/dist" \
        --volume pam-sshca-loginuid-cargo:/root/.cargo \
        --volume "pam-sshca-loginuid-target-rocky$release:/target" \
        --env CARGO_TARGET_DIR=/target \
        "$image" sh -euc '
            cp -r /src/Cargo.* /src/src /src/tests /src/scripts .
            rpm -q pam openssh-server

            echo "--- lint"
            cargo fmt --check
            cargo clippy --locked --all-targets -- -D warnings

            echo "--- unit tests"
            cargo test --locked

            echo "--- logins"
            cargo build --locked --release
            install -m 755 /target/release/libpam_sshca_loginuid.so /dist/pam_sshca_loginuid.so
            scripts/test-logins.sh /dist/pam_sshca_loginuid.so
        '
done
