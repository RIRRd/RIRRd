#!/bin/bash
# This script changes package-manager state only in an isolated, disposable guest.
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
[[ $# -eq 2 && -f /.dockerenv && $0 == /fixture/guest.sh && $(id -u) == 0 ]]
[[ ! -d /run/systemd/system && ! -e /etc/rust-irrd && ! -e /var/lib/rust-irrd ]]
[[ ! -e /usr/bin/rust-irrd ]]
if id rust-irrd >/dev/null 2>&1; then
    echo 'expected a clean base without a rust-irrd account' >&2
    exit 1
fi
kind=$1
mode=$2
[[ $mode == fresh || $mode == upgrade ]]
old=0.1.0-beta.6
new=$(cat /fixture/candidate-version)
config=/etc/rust-irrd/irrd.toml
state=/var/lib/rust-irrd/state/irrd.redb
prev=/fixture/previous.$kind

if [[ $kind == deb ]]; then
    archive=/fixture/apt/candidate.deb
    [[ $(dpkg-deb -f "$prev" Architecture) == "$(dpkg --print-architecture)" ]]
    [[ $(dpkg-deb -f "$archive" Architecture) == "$(dpkg --print-architecture)" ]]
    verify() {
        sqv --keyring=/fixture/fixture.gpg --signature-file="$archive.sig" "$1"
    }
    install_previous() {
        dpkg --force-confold --install "$prev"
    }
    install_candidate() {
        printf '%s\n' 'deb [signed-by=/tmp/unknown-key.gpg] file:/fixture/apt ./' >/tmp/fixture.list
        local apt=(apt-get -o Dir::Etc::sourcelist=/tmp/fixture.list -o Dir::Etc::sourceparts=-
            -o Dir::State::lists=/tmp/fixture-lists -o Acquire::Languages=none
            -o Dpkg::Options::=--force-confold -o Acquire::AllowInsecureRepositories=false
            -o APT::Update::Error-Mode=any)
        mkdir -p /tmp/fixture-lists/partial
        if "${apt[@]}" update >/tmp/unknown-key.log 2>&1; then
            echo 'unexpectedly accepted an unknown APT signer' >&2
            exit 1
        fi
        printf '%s\n' 'deb [signed-by=/fixture/fixture.gpg] file:/fixture/apt ./' >/tmp/fixture.list
        "${apt[@]}" update
        "${apt[@]}" -y --no-install-recommends install rust-irrd
    }
elif [[ $kind == rpm ]]; then
    archive=/fixture/rpm/candidate.rpm
    [[ $(rpm -qp --queryformat '%{ARCH}' "$prev") == "$(uname -m)" ]]
    [[ $(rpm -qp --queryformat '%{ARCH}' "$archive") == "$(uname -m)" ]]
    if [[ -d /offline ]]; then
        rpmkeys --import /etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-43-primary
        rpmkeys --define "_pkgverify_level signature" --checksig /offline/*.rpm
        rpm -U /offline/*.rpm
    fi
    verify() {
        gpgv --keyring /fixture/fixture.gpg "$archive.sig" "$1"
    }
    install_previous() {
        rpm -U --oldpackage "$prev"
    }
    install_candidate() {
        if rpmkeys --checksig "$archive"; then
            echo 'unexpectedly accepted RPM with an unknown signer' >&2
            exit 1
        fi
        rpmkeys --import /fixture/fixture.asc
        rpmkeys --define "_pkgverify_level signature" --checksig "$archive"
        rpm -U "$archive"
    }
else
    exit 1
fi

verify "$archive"
cp "$archive" /tmp/damaged
printf 'altered' >>/tmp/damaged
if verify /tmp/damaged; then
    echo 'unexpectedly accepted modified candidate' >&2
    exit 1
fi
echo "PASS $kind $mode verified detached signature and rejected tampered bytes"

smoke() {
    local version=$1
    shift
    [[ $(/usr/bin/rust-irrd --version) == "rust-irrd $version" ]]
    bash /fixture/test-install.sh "$@" /fixture/example.rpsl
    echo "PASS $kind $mode $version ownership, unit, import or reopen, WHOIS, SIGTERM and verification"
}

if [[ $mode == fresh ]]; then
    install_candidate
    smoke "$new"
    exit
fi
install_previous
smoke "$old"
sed -i 's/^max_connections = .*/max_connections = 47/' "$config"
grep -Fx 'max_connections = 47' "$config"
sha256sum "$config" "$state" > /tmp/prior.sha256
cp -p "$state" /tmp/prior.redb
account=$(id -u rust-irrd):$(id -g rust-irrd)
install_candidate
sha256sum -c /tmp/prior.sha256
[[ $(id -u rust-irrd):$(id -g rust-irrd) == "$account" ]]
smoke "$new" --reuse
# Write a second registration using the candidate. Binary-only rollback
# must read it. Restoring the original offline copy must remove it again.
cp /fixture/example.rpsl /tmp/expanded.rpsl
printf '\nroute6: 2001:db8:100::/48\norigin: AS64496\nsource: EXAMPLE\n' >> /tmp/expanded.rpsl
chmod 0644 /tmp/expanded.rpsl
runuser -u rust-irrd -- /usr/bin/rust-irrd --config "$config" import snapshot \
    --source EXAMPLE --file /tmp/expanded.rpsl
verify_count() {
    local count=$1
    runuser -u rust-irrd -- /usr/bin/rust-irrd --config "$config" database verify |
        grep -Fx "{\"objects\":$count}"
}
verify_count 2
sha256sum "$config" "$state" > /tmp/candidate.sha256
install_previous
sha256sum -c /tmp/candidate.sha256
[[ $(id -u rust-irrd):$(id -g rust-irrd) == "$account" ]]
smoke "$old" --reuse
verify_count 2
# Also rehearse a full state restore from the pre-upgrade offline copy.
cp -p /tmp/prior.redb "$state.restore"
mv -f "$state.restore" "$state"
sha256sum -c /tmp/prior.sha256
smoke "$old" --reuse
verify_count 1
echo "PASS $kind rollback preserved the operator configuration, service identity and registry"
