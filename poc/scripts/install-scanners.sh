#!/usr/bin/env bash
set -euo pipefail

# Install core OS security scanners (ClamAV, YARA, libmagic, Gitleaks) across Ubuntu Noble & Debian Bookworm.
SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

${SUDO} apt-get update -qq
${SUDO} apt-get install -y -qq --no-install-recommends \
  clamav \
  yara \
  file \
  curl \
  ca-certificates \
  tar

if ! command -v gitleaks >/dev/null 2>&1; then
  if apt-cache show gitleaks >/dev/null 2>&1; then
    ${SUDO} apt-get install -y -qq --no-install-recommends gitleaks
  else
    GITLEAKS_VER="8.24.2"
    ARCH="$(uname -m)"
    case "${ARCH}" in
      x86_64|amd64) GL_ARCH="x64" ;;
      aarch64|arm64) GL_ARCH="arm64" ;;
      *) echo "Unsupported architecture for gitleaks: ${ARCH}" >&2; exit 1 ;;
    esac
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "${TMP_DIR}"' EXIT
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VER}/gitleaks_${GITLEAKS_VER}_linux_${GL_ARCH}.tar.gz" \
      -o "${TMP_DIR}/gitleaks.tar.gz"
    tar -xzf "${TMP_DIR}/gitleaks.tar.gz" -C "${TMP_DIR}" gitleaks
    ${SUDO} install -m 0755 "${TMP_DIR}/gitleaks" /usr/local/bin/gitleaks
  fi
fi

clamscan --version
yara --version
gitleaks version
file --version | head -n 1
