# Third-party notices

RIRRd project code is MIT licensed. Dependency licenses remain their own. The exact graph and checksums are pinned in Cargo.lock. Development builds include optional RTR support and a native RPKI validator on Linux. The published beta.5 release predates those components.

Native beta archives also include a generated `THIRD_PARTY_LICENSES.txt` inventory
and deduplicated texts for the selected Linux dependency graph. These are collected
from the locked source packages, not fetched at application runtime. See the
[package guide](deploy/packages/README.md) for the explicit Inflector clarification.
The BSD-2-Clause reference text in `licenses/SPDX-BSD-2-Clause.txt` comes from
SPDX license-list-data v3.27.0, `text/BSD-2-Clause.txt`; it is labeled as reference
text rather than a reconstructed upstream copyright notice.

RIRRd uses irrd-bgp, irrd-core, irrd-metrics, irrd-rpki (Linux) and irrd-rtr from
[ParadoxNetworks rust-irrd](https://github.com/paradoxnetworks/rust-irrd/tree/4a473e98d2eb18e6b7591c396af3873e48b5296c).
The pinned components provide passive BGP collection, RPKI parsing and validation, SLURM support, metrics,
the router protocol and native prefix-list and AS-path rendering through the
bgpq4 1.12 port in irrd-core. The [BSD licence](licenses/ParadoxNetworks-BSD-2-Clause.txt)
and [upstream notices](licenses/ParadoxNetworks-third-party-notices.md) accompany
these dependencies. The upstream notices also describe components outside the
RIRRd binary.

The authoritative public key validator uses
[rPGP](https://github.com/rpgp/rpgp/tree/eb05aadd5744d8e633cdffa7c34293e7fb99a147)
and [RustCrypto RSA](https://github.com/RustCrypto/RSA), each dual licensed
under MIT or Apache-2.0. The exact revisions are recorded in Cargo.lock.
