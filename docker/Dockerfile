# Build and test environment for one Rocky Linux release. See scripts/test-rocky.sh.
# Uses the distribution's own Rust, so that the module can be built with it.
ARG ROCKY=10
ARG OPENBAO=2.7.3
FROM openbao/openbao:${OPENBAO} AS openbao
FROM rockylinux/rockylinux:${ROCKY}
RUN dnf install -y pam-devel gcc git-core rust cargo clippy rustfmt \
        openssh-server openssh-clients openssl sudo rsyslog \
 && dnf clean all
COPY --from=openbao /usr/bin/bao /usr/local/bin/bao
WORKDIR /work
