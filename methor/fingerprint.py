import hashlib
import struct


def ja3(ch):
    ver = ch.get("tls_version", 0)
    ciphers = ",".join(str(c) for c in ch.get("ciphers", []))
    exts = ",".join(str(e) for e in ch.get("extensions", []))
    curves = ",".join(str(c) for c in ch.get("curves", []))
    pfs = ",".join(str(p) for p in ch.get("point_formats", []))
    return hashlib.md5(("%s,%s,%s,%s,%s" % (ver, ciphers, exts, curves, pfs)).encode()).hexdigest()


def ja4(ch):
    ver = ch.get("tls_version", 0)
    ciphers = ",".join(str(c) for c in ch.get("ciphers", []))
    exts = ",".join(str(e) for e in ch.get("extensions", []))
    sigs = ",".join(str(s) for s in ch.get("sig_algs", []))
    alpn = ",".join(ch.get("alpn", []))
    return hashlib.md5(("%s,%s,%s,%s,%s" % (ver, ciphers, exts, sigs, alpn)).encode()).hexdigest()


def ja4s(ch):
    ver = ch.get("tls_version", 0)
    ciphers = ",".join(str(c) for c in ch.get("ciphers", []))
    exts = ",".join(str(e) for e in ch.get("extensions", []))
    sigs = ",".join(str(s) for s in ch.get("sig_algs", []))
    alpn = ",".join(ch.get("alpn", []))
    sni = ch.get("sni", "")
    return hashlib.md5(("%s,%s,%s,%s,%s,%s" % (ver, ciphers, exts, sigs, alpn, sni)).encode()).hexdigest()


def http2_fingerprint(settings):
    pairs = []
    for sid, val in settings.items():
        pairs.append("%d=%d" % (sid, val))
    return hashlib.md5(",".join(sorted(pairs)).encode()).hexdigest()[:16]


def ech_fingerprint(ech_config):
    if not ech_config:
        return None
    return hashlib.md5(ech_config[:64] if isinstance(ech_config, bytes) else str(ech_config).encode()).hexdigest()[:16]


def cipher_name(c):
    names = {
        0x1301: "TLS_AES_128_GCM_SHA256",
        0x1302: "TLS_AES_256_GCM_SHA384",
        0x1303: "TLS_CHACHA20_POLY1305_SHA256",
        0x1304: "TLS_AES_128_CCM_SHA256",
        0x1305: "TLS_AES_256_CCM_SHA256",
        0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc028: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0x009d: "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009c: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    }
    return names.get(c, hex(c))
