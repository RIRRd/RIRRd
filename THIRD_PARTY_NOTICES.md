# Third-party notices

RIRRd project code is MIT licensed. Dependency licenses remain their own. The exact graph and checksums are pinned in Cargo.lock. Linux packages include the RPKI validation library. Their license inventory includes its notices.

Native packages also include a generated `THIRD_PARTY_LICENSES.txt` inventory
and deduplicated texts for the selected Linux dependency graph. These are collected
from the locked source packages, not fetched at application runtime. See the
[package guide](deploy/packages/README.md) for the explicit Inflector clarification.
The BSD-2-Clause reference text in `licenses/SPDX-BSD-2-Clause.txt` comes from
SPDX license-list-data v3.27.0, `text/BSD-2-Clause.txt`; it is labeled as reference
text rather than a reconstructed upstream copyright notice.


The authoritative public key validator uses
[rPGP](https://github.com/rpgp/rpgp/tree/eb05aadd5744d8e633cdffa7c34293e7fb99a147)
and [RustCrypto RSA](https://github.com/RustCrypto/RSA), each dual licensed
under MIT or Apache-2.0. The exact revisions are recorded in Cargo.lock.

Optional `CRYPT-PW` verification uses
[crypt3_rs](https://github.com/imgurbot12/crypt3), licensed under MIT.
