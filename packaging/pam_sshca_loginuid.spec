# Built by scripts/build-rpm.sh, which fills in the version from Cargo.toml.
# Cargo downloads the dependencies in Cargo.lock, so this needs a network.

# The release profile strips the module, which leaves nothing to put in these.
%global debug_package %{nil}

Name:           pam_sshca_loginuid
Version:        @VERSION@
Release:        1%{?dist}
Summary:        PAM module that sets the audit login UID from an SSH certificate
# This is also the license of every crate that is linked in.
License:        MIT OR Apache-2.0
URL:            https://github.com/mattmix/pam_sshca_loginuid
Source0:        %{name}.tar.gz

BuildRequires:  cargo >= 1.91
BuildRequires:  gcc
BuildRequires:  pam-devel
Requires:       openssh-server
Requires:       pam

%description
Lets administrators log in over SSH directly as root, and still shows in the
audit log who each of them was. The module sets the login UID of the session to
that of the user named in their SSH client certificate.

Installing this package changes nothing until you add the module to
/etc/pam.d/sshd. See the README. Take it out again before you remove the package,
or nobody can log in over SSH.

%prep
%autosetup -n %{name}

%build
cargo build --release --locked

%install
install -D -p -m 755 target/release/libpam_sshca_loginuid.so \
    %{buildroot}%{_libdir}/security/pam_sshca_loginuid.so

%files
%license LICENSE-APACHE LICENSE-MIT
%doc README.md docs
%{_libdir}/security/pam_sshca_loginuid.so
