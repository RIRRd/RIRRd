#!/usr/bin/env bash
# Download a tagged package and check provenance and SHA-256.
set -euo pipefail
version=0.1.10
format=auto
download_only=0
destination=
usage() { printf '%s\n' 'Usage: bash tools/install.sh [--version X.Y.Z|X.Y.Z-beta.N] [--format deb|rpm] [--download-only DIRECTORY]'; }
die() { printf '%s\n' "$*" >&2; exit 1; }
while (($#)); do
    case $1 in
        --version|--format|--download-only)
            (($# >= 2)) || die 'Missing option value'
            case $1 in
                --version) version=$2 ;;
                --format) format=$2 ;;
                --download-only)
                    [[ $2 == *[![:space:]]* && $2 != -* ]] ||
                        die 'Expected a directory after --download-only (use ./ for names starting with -)'
                    download_only=1
                    destination=$2 ;;
            esac
            shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; die 'Unknown argument' ;;
    esac
done
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-beta\.[1-9][0-9]*)?$ ]] ||
    die 'Select an explicit X.Y.Z or X.Y.Z-beta.N version'
[[ $(uname -s) = Linux ]] || die 'Release packages require Linux'
case $(uname -m) in
    x86_64) deb_arch=amd64; rpm_arch=x86_64;;
    aarch64|arm64) deb_arch=arm64; rpm_arch=aarch64;;
    *) die 'Supported package architectures: x86-64 and ARM64';;
esac
if [[ $format = auto ]]; then
    if command -v apt-get >/dev/null; then format=deb
    elif command -v dnf >/dev/null; then format=rpm
    else die 'Select --format deb or --format rpm for downloading'; fi
fi
base=${version%%-*}
deb_version=$base
rpm_release=1
if [[ $version == *-beta.* ]]; then
    deb_version="$base.${version#*-}"
    rpm_release="0.1.${version#*-}"
fi
case $format in
    deb) archive="rust-irrd_${deb_version}-1_${deb_arch}.deb"; manager=apt-get;;
    rpm) archive="rust-irrd-$base-$rpm_release.${rpm_arch}.rpm"; manager=dnf;;
    *) die 'Package format must be deb or rpm';;
esac
for tool in curl sha256sum awk mktemp; do command -v "$tool" >/dev/null || die "Missing required tool: $tool"; done
if (( ! download_only )); then
    [[ $EUID -eq 0 ]] || die 'Install as root, or use --download-only DIRECTORY'
    command -v "$manager" >/dev/null || die "Missing package manager: $manager"
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
release="https://github.com/RIRRd/RIRRd/releases/download/v$version"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 --max-filesize 268435456 --output "$work/$archive" "$release/$archive"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 --max-filesize 65536 --output "$work/SHA256SUMS" "$release/SHA256SUMS"
# Signed releases use the exact tag and release workflow. Only the five
# explicit historical tags predate the provenance bundle.
case $version in
    0.1.0-beta.[1-5])
        echo 'Legacy prerelease. Only package checksum verification is available.' >&2 ;;
    *)
        command -v gh >/dev/null || die 'GitHub CLI with gh attestation verify is required'
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 --max-filesize 16777216 --output "$work/provenance.sigstore.json" "$release/provenance.sigstore.json"
        for name in SHA256SUMS "$archive"; do
            gh attestation verify "$work/$name" --hostname github.com --repo RIRRd/RIRRd \
                --bundle "$work/provenance.sigstore.json" --deny-self-hosted-runners \
                --signer-workflow RIRRd/RIRRd/.github/workflows/beta-release.yml \
                --source-ref "refs/tags/v$version" || die 'Release provenance check failed'
        done ;;
esac
# Match exactly one expected basename. Never trust a manifest's arbitrary paths.
awk -v name="$archive" '$2 == "./" name || $2 == name { print $1 "  " name; count++ } END { if (count != 1) exit 1 }' "$work/SHA256SUMS" > "$work/selected.sha256" || die 'Checksum manifest does not contain exactly one matching package'
(cd "$work" && sha256sum --strict --check selected.sha256) || die 'Package checksum verification failed'
if (( download_only )); then
    mkdir -p -- "$destination"
    [[ ! -e $destination/$archive && ! -e $destination/SHA256SUMS ]] || die 'Download destination already contains release files'
    files=("$work/$archive" "$work/SHA256SUMS")
    if [[ -e $work/provenance.sigstore.json ]]; then
        [[ ! -e $destination/provenance.sigstore.json && ! -L $destination/provenance.sigstore.json ]] || die 'Release proof already exists'
        files+=("$work/provenance.sigstore.json")
    fi
    [[ ! -L $destination/$archive && ! -L $destination/SHA256SUMS ]] || die 'Cannot replace a symbolic link'
    install -m 0644 -- "${files[@]}" "$destination/"
    printf 'Verified package saved to %s/%s\n' "$destination" "$archive"
else
    case $format in
        deb) apt-get install -- "$work/$archive";;
        rpm) dnf install -- "$work/$archive";;
    esac
    printf '%s\n' 'Configure /etc/rust-irrd/irrd.toml and import your snapshot before explicitly starting rust-irrd.service.'
fi
