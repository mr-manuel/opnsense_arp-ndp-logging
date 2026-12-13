#!/bin/sh
# Builds the plugin and signs the pkg repository. Runs inside the FreeBSD VM
# of .github/workflows/build.yml (needs bmake and pkg from FreeBSD base,
# installs git if missing). The plugin version is read from .plugin-version
# (written by the workflow from the tag), default 0.0.0-dev.
# Signing is skipped when PKG_REPO_PRIVATE_KEY is empty.

set -e

# pkg create takes file ownership from the staged files (the plist sets no
# owner), so build as root: installed files must belong to root.
if [ "$(id -u)" -ne 0 ]; then
  exec sudo -E sh "$0" "$@"
fi

if [ -d "${GITHUB_WORKSPACE}" ]; then
  cd "${GITHUB_WORKSPACE}"
fi
if ! command -v git > /dev/null; then
  env ASSUME_ALWAYS_YES=yes IGNORE_OSVERSION=yes pkg install -y git
fi
git config --global --add safe.directory "$(pwd)"

version="0.0.0-dev"
if [ -f .plugin-version ]; then
  version=$(cat .plugin-version)
fi

freebsd-version
make PLUGIN_VERSION="${version}" package

if [ -n "${PKG_REPO_PRIVATE_KEY}" ]; then
  echo "${PKG_REPO_PRIVATE_KEY}" > /tmp/repo.key
  chmod 600 /tmp/repo.key
  openssl rsa -in /tmp/repo.key -pubout -out work/pkg/mr-manuel_arp-ndp-logging.pub
  pkg repo work/pkg /tmp/repo.key
  rm -f /tmp/repo.key
  cp repo-conf/mr-manuel_arp-ndp-logging.conf work/pkg/mr-manuel_arp-ndp-logging.conf
else
  echo "PKG_REPO_PRIVATE_KEY not set, skipping repo signing (fine for a smoke test)"
fi

# Final repo content (meta.conf, packagesite.pkg, key, conf) for the log.
ls -la work/pkg
