# Maintainer: SyncodeX7 <syncodex7@github.com>
pkgname=methor
pkgver=0.2.0
pkgrel=1
pkgdesc="Encrypted-traffic metadata forensics CLI: TLS SNI, JA3/JA4/JA4S, anomaly detection, threat-intel correlation"
arch=('any')
url="https://github.com/SyncodeX7/MeThor"
license=('GPL3')
depends=('python' 'python-click' 'python-rich')
makedepends=('python-setuptools' 'python-build' 'python-wheel' 'python-pip')
source=("https://files.pythonhosted.org/packages/source/m/methor/methor-${pkgver}.tar.gz")
sha256sums=('SKIP')

build() {
  cd "${srcdir}/${pkgname}-${pkgver}"
  python -m build --no-isolation
}

package() {
  cd "${srcdir}/${pkgname}-${pkgver}"
  python -m installer --destdir="${pkgdir}" dist/*.whl
  install -Dm644 README.md "${pkgdir}/usr/share/doc/${pkgname}/README.md"
  install -Dm644 LICENSE "${pkgdir}/usr/share/licenses/${pkgname}/LICENSE"
}
