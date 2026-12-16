"""Select the exact, reviewed upstream wheel and label reports consistently."""
import os

RELEASES = {
    '4.5.4': (
        '8e8080dab744a348b7d0e6efcb53f403301dd075',
        'https://files.pythonhosted.org/packages/6b/6e/751a04df945c2169e68d8c98f2a9783ccab14903093b9eb348db601a4c0c/irrd-4.5.4-py3-none-any.whl#sha256=0ee7a0d64d8aef7c8b7ee0d2f7a24ff96c4ff1aa37b8d443cd2f3445ff939929',
    ),
    '4.5.6': (
        '9ed2efcd952c34b60cacd4b24c0df06f60774e32',
        'https://files.pythonhosted.org/packages/3d/ce/db2b38b68b39312365528ee75a7563c62c482715031420c357acf18a09a0/irrd-4.5.6-py3-none-any.whl#sha256=2f451684e030534bc877bb7a1b71f117c3789e1daa9f11634ca7c870eaf9578e',
    ),
}
VERSION = os.environ.get('IRRD_ORACLE_VERSION', '4.5.4')
if VERSION not in RELEASES:
    raise SystemExit('Unsupported IRRd comparison version')
REVISION, WHEEL = RELEASES[VERSION]
if os.environ.get('IRRD_ORACLE_REVISION', REVISION) != REVISION:
    raise SystemExit('Upstream revision disagrees with selected release')
LABEL = f'IRRd {VERSION} at {REVISION}'

if __name__ == '__main__':
    print(WHEEL)
