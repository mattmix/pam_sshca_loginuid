# Build and test environment for one Rocky Linux release. See scripts/test-rocky.sh.
# Uses the distribution's own Rust, so that the module can be built with it.
#
# Releases are built in here, so the images are pinned. To update one, get its new
# digest with: docker buildx imagetools inspect rockylinux/rockylinux:10
ARG ROCKY=10
FROM openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9 AS openbao
FROM rockylinux/rockylinux:8@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6 AS rocky8
FROM rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4 AS rocky9
FROM rockylinux/rockylinux:10@sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8 AS rocky10

FROM rocky${ROCKY}
RUN dnf install -y pam-devel gcc git-core rust cargo clippy rustfmt \
        openssh-server openssh-clients openssl sudo rsyslog rpm-build \
 && dnf clean all
COPY --from=openbao /usr/bin/bao /usr/local/bin/bao
WORKDIR /work
