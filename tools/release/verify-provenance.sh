#!/usr/bin/env bash
# Run only on the tagged publisher, for staged and downloaded assets.
set -euo pipefail
dir=$1
bundle=$2
test -s "$bundle"
test "$GITHUB_REPOSITORY" = RIRRd/RIRRd
[[ $GITHUB_REF =~ ^refs/tags/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-beta\.[1-9][0-9]*)?$ ]]
(cd "$dir" && sha256sum --strict --check SHA256SUMS)
for asset in "$dir"/{*.deb,*.rpm,install.sh,SHA256SUMS}; do
    gh attestation verify "$asset" --hostname github.com --repo "$GITHUB_REPOSITORY" \
        --bundle "$bundle" --deny-self-hosted-runners \
        --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/beta-release.yml" \
        --source-ref "$GITHUB_REF" --source-digest "$GITHUB_SHA"
done
