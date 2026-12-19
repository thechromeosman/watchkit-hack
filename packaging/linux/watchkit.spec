%global _build_id_links none
%global debug_package %{nil}
%global __os_install_post %{nil}
Name:           watchkit
Version:        %{kitversion}
Release:        1
Summary:        Local extension, Git and network review tools
License:        LicenseRef-Watchkit AND BSD-3-Clause
ExclusiveArch:  x86_64
Requires:       git-core
Requires:       xdg-utils
Requires:       (zenity or kdialog)
AutoReqProv:    no

%description
Inspect browser extension packages, check staged Git additions for potential
secrets and review locally cached device metadata in a desktop browser.
The optional pre-commit hook is managed inside a chosen repository.

%install
mkdir -p "%{buildroot}"
cp -a "%{kitroot}/usr" "%{buildroot}/"

%files
%defattr(-,root,root,-)
%attr(0755,root,root) /usr/bin/watchkit
/usr/share/applications/watchkit.desktop
/usr/share/icons/hicolor/scalable/apps/watchkit.svg
/usr/share/man/man1/watchkit.1.gz
%dir /usr/share/doc/watchkit
%doc /usr/share/doc/watchkit/README.md
%doc /usr/share/doc/watchkit/SECURITY.md
%doc /usr/share/doc/watchkit/CHANGELOG.md
%doc /usr/share/doc/watchkit/copyright
%dir /usr/share/licenses/watchkit
%license /usr/share/licenses/watchkit/Go-LICENSE
