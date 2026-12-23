# Written by packaging/build.py. The files are ready, rpmbuild only packs them.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
%global source_date_epoch_from_changelog 0
%global clamp_mtime_to_source_date_epoch 1
%global use_source_date_epoch_as_buildtime 1

Name: aurecon
Version: @VERSION@
Release: 1
Summary: @SUMMARY@
License: @LICENCE@
URL: @HOME@
Packager: @OWNER@
Requires: python3 >= 3.10
Recommends: ca-certificates, iproute
Suggests: chromium, iw
Provides: AuRecon = %{version}
AutoReqProv: no

%description
@ABOUT@

%install
cp -a @ROOT@/. %{buildroot}/

%files
%license /usr/share/licenses/aurecon
%doc /usr/share/doc/aurecon
/usr/bin/aurecon
/usr/bin/AuRecon
/usr/lib/aurecon
/usr/share/applications/aurecon.desktop
/usr/share/icons/hicolor/scalable/apps/aurecon.svg
/usr/share/bash-completion/completions/aurecon
/usr/share/zsh/site-functions/_aurecon
/usr/share/fish/vendor_completions.d/aurecon.fish
/usr/share/man/man1/aurecon.1*
/usr/share/man/id/man1/aurecon.1*
