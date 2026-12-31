Name:           horizon
Version:        %{horizon_version}
Release:        1%{?dist}
Summary:        HORIZON CLI - commercial Minecraft Fabric launcher with distributed storage

License:        Proprietary
URL:            https://horizon.invalid/
Source0:        horizon
Source1:        horizon-license-server
Source2:        docs
BuildArch:      x86_64

Requires:       glibc
Requires:       fuse3
Recommends:     libsecret
Recommends:     xdg-utils

%description
HORIZON CLI is a native Linux command-line launcher for Minecraft Java Edition
with Fabric Loader support. Every instance is composed of twelve independent
component stores (distributed storage), exposed to the game through a FUSE3
virtual filesystem with a reported compatibility fallback. Private stores and
diagnostic HLOG logs are encrypted (XChaCha20-Poly1305), game sessions run under
a detached supervisor that survives terminal close, and commercial licenses use
Ed25519-signed tokens with an offline grace period.

%prep

%build

%install
install -Dm755 %{SOURCE0} %{buildroot}%{_bindir}/horizon
install -Dm755 %{SOURCE1} %{buildroot}%{_bindir}/horizon-license-server
install -d %{buildroot}%{_docdir}/horizon
cp -r %{SOURCE2}/* %{buildroot}%{_docdir}/horizon/
install -m644 %{_sourcedir}/PROGRESS.md %{buildroot}%{_docdir}/horizon/PROGRESS.md
install -m644 %{_sourcedir}/KNOWN_ISSUES.md %{buildroot}%{_docdir}/horizon/KNOWN_ISSUES.md
install -m644 %{_sourcedir}/README.md %{buildroot}%{_docdir}/horizon/README.md

%files
%{_bindir}/horizon
%{_bindir}/horizon-license-server
%{_docdir}/horizon

%changelog
* Thu Dec 31 2026 HORIZON <noreply@horizon.invalid> - 0.1.0-1
- Initial commercial release: distributed stores, FUSE VFS, Minecraft/Fabric engine,
  MRPack import/export, mod manager, Microsoft auth, HLOG, detached supervisor,
  licensing backend, signed updater.
