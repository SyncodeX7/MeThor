%global pypi_name methor

Name:           methor
Version:        0.2.0
Release:        1%{?dist}
Summary:        Encrypted-traffic metadata forensics CLI

License:        GPL-3.0-or-later
URL:            https://github.com/SyncodeX7/MeThor
Source0:        https://files.pythonhosted.org/packages/source/m/methor/methor-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  python3-devel
BuildRequires:  python3-setuptools
BuildRequires:  python3-pip
BuildRequires:  python3-wheel
BuildRequires:  python3-build

Requires:       python3-click
Requires:       python3-rich

%description
MeThor fingerprints encrypted sessions (TLS 1.3, DoH, DoT) by timing,
size patterns, SNI, JA3/JA4/JA4S hashes, and flow statistics, then
correlates them against threat-intel feeds. Pure Python, live capture,
no tshark or Zeek required.

%prep
%autosetup -n %{pypi_name}-%{version}

%build
%py3_build

%install
%py3_install

%files
%license LICENSE
%doc README.md
%{_bindir}/methor
%{python3_sitelib}/methor/

%changelog
* Wed Dec 10 2026 SyncodeX7 <syncodex7@github.com> - 0.2.0-1
- Initial release.
