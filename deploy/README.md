# Deployment inputs

`opkg-key` is vendored verbatim from OpenWrt v21.02.0,
`package/system/opkg/files/opkg-key` — the release that ships usign at the
same pin as QSDK (`f1f65026`). opkg calls it as
`opkg-key verify <sigfile> <list>` for every feed list it downloads.

The deployment group (`usign-ts/deployment/deploy.c`) reproduces these OpenWrt/QSDK
recipes, in this order, from a clean staging root:

| Step | Recipe (OpenWrt v21.02.0) | What it does |
|---|---|---|
| build key | `package/base-files/Makefile`, Build/Configure | `usign -G -s key-build -p key-build.pub -c "Local build key"` |
| feed index | `package/Makefile`, index | `gzip -9nc Packages > Packages.gz`; `usign -S -m Packages -s key-build` |
| usign | `package/system/usign/Makefile` | `INSTALL_BIN usign /usr/bin`; `ln -s usign /usr/bin/signify` |
| libubox | `package/libs/libubox/Makefile` (2020 tree, unversioned .so) | `INSTALL_DATA libubox.so /lib/` |
| opkg-key | `package/system/opkg/Makefile` | `INSTALL_BIN opkg-key /usr/sbin/`; `/etc/opkg/keys` |
| trusted key | `package/base-files/Makefile`, install-key | `cp key-build.pub /etc/opkg/keys/$(usign -F -p key-build.pub)` |

The target's `/bin/sh`, `zcat`, `cat`, `cp`, `mkdir`, `rm` are BusyBox
applets; the staged root uses a static BusyBox for them.
