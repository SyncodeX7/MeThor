import struct
import socket
import os

LINK_ETHERNET = 1
LINK_RAW = 101
LINK_LINUX_SLL = 113
LINK_LINUX_SLL2 = 114

ETH_IPV4 = 0x0800
ETH_IPV6 = 0x86DD
ETH_VLAN = 0x8100

PROTO_TCP = 6
PROTO_UDP = 17

TLS_HANDSHAKE = 0x16
TLS_CLIENT_HELLO = 0x01
TLS_EXT_SERVER_NAME = 0x00
TLS_EXT_SUPPORTED_GROUPS = 0x0a
TLS_EXT_SIGNATURE_ALGORITHMS = 0x0d
TLS_EXT_ALPN = 0x10

CIPHER_NAMES = {
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003d: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x006a: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x0088: "TLS_PSK_WITH_RC4_128_SHA",
    0x0089: "TLS_PSK_WITH_3DES_EDE_CBC_SHA",
    0x008a: "TLS_PSK_WITH_AES_128_CBC_SHA",
    0x008b: "TLS_PSK_WITH_AES_256_CBC_SHA",
    0x009c: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009d: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009e: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x009f: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xc007: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xc008: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xc009: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xc00a: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xc00b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xc00c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xc00d: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xc00e: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xc00f: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xc010: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xc011: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xc012: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xc013: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xc014: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xc023: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xc024: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xc027: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xc028: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_SHA256",
    0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_SHA384",
    0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_SHA256",
    0xc030: "TLS_ECDHE_RSA_WITH_AES_256_SHA384",
    0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_SHA256",
    0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_SHA384",
    0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xccaa: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_256_CCM_SHA256",
    0xff01: "GREASE",
    0x0a0a: "GREASE",
    0x1a1a: "GREASE",
    0x2a2a: "GREASE",
    0x3a3a: "GREASE",
    0x4a4a: "GREASE",
    0x5a5a: "GREASE",
    0x6a6a: "GREASE",
    0x7a7a: "GREASE",
    0x8a8a: "GREASE",
    0x9a9a: "GREASE",
    0xaaaa: "GREASE",
    0xbaba: "GREASE",
    0xcaca: "GREASE",
    0xdada: "GREASE",
    0xeaea: "GREASE",
    0xfafa: "GREASE",
}

EXTENSION_NAMES = {
    0x00: "server_name",
    0x05: "status_request",
    0x0a: "supported_groups",
    0x0b: "ec_point_formats",
    0x0d: "signature_algorithms",
    0x0e: "use_srtp",
    0x0f: "heartbeat",
    0x10: "application_layer_protocol_negotiation",
    0x11: "signed_certificate_timestamp",
    0x12: "client_certificate_type",
    0x13: "server_certificate_type",
    0x15: "padding",
    0x17: "post_handshake_auth",
    0x18: "signature_algorithms_cert",
    0x19: "key_share",
    0x1b: "psk_key_exchange_modes",
    0x1d: "early_data",
    0x1e: "supported_versions",
    0x1f: "cookie",
    0x21: "psk",
    0x22: "ticket",
    0x24: "external_id_hash",
    0x25: "external_psk",
    0x26: "encrypted_client_hello",
    0x27: "delegate_credential",
    0x2a: "post_quantum",
    0x2b: "connect_addresses",
    0xff01: "GREASE",
    0x0a0a: "GREASE",
    0x1a1a: "GREASE",
    0x2a2a: "GREASE",
    0x3a3a: "GREASE",
    0x4a4a: "GREASE",
    0x5a5a: "GREASE",
    0x6a6a: "GREASE",
    0x7a7a: "GREASE",
    0x8a8a: "GREASE",
    0x9a9a: "GREASE",
    0xaaaa: "GREASE",
    0xbaba: "GREASE",
    0xcaca: "GREASE",
    0xdada: "GREASE",
    0xeaea: "GREASE",
    0xfafa: "GREASE",
}

TLS_VERSIONS = {
    0x0300: "SSLv3",
    0x0301: "TLSv1.0",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}

CURVE_NAMES = {
    0x0000: "GREASE",
    0x0001: "secp256k1",
    0x0002: "brainpoolP256r1",
    0x0003: "brainpoolP384r1",
    0x0004: "brainpoolP512r1",
    0x0005: "x25519",
    0x0006: "x448",
    0x0007: "secp256r1",
    0x0008: "secp384r1",
    0x0009: "secp521r1",
    0x000a: "GREASE",
    0x000b: "GREASE",
    0x000c: "GREASE",
    0x000d: "GREASE",
    0xfe00: "KEM",
}


class PcapReader:
    def __init__(self, path):
        self.path = path
        self.fd = open(path, "rb")
        self._parse_header()

    def _parse_header(self):
        magic = self.fd.read(4)
        if len(magic) < 4:
            raise ValueError("empty pcap")
        if magic == b"\xd4\xc3\xb2\xa1":
            self.endian = "<"
            self.nanoseconds = False
        elif magic == b"\xa1\xb2\xc3\xd4":
            self.endian = ">"
            self.nanoseconds = False
        elif magic == b"\xa1\xb2\x3c\x4d":
            self.endian = "<"
            self.nanoseconds = True
        elif magic == b"\x4d\x3c\xb2\xa1":
            self.endian = ">"
            self.nanoseconds = True
        else:
            raise ValueError("unknown pcap magic %r" % magic)
        rest = self.fd.read(20)
        self.version_major, self.version_minor, self.thiszone, self.sigfigs, self.snaplen, self.network = struct.unpack(self.endian + "HHIIII", rest)

    def packets(self):
        while True:
            header = self.fd.read(16)
            if len(header) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(self.endian + "IIII", header)
            if self.nanoseconds:
                ts = ts_sec + ts_usec / 1e9
            else:
                ts = ts_sec + ts_usec / 1e6
            data = self.fd.read(incl_len)
            if len(data) < incl_len:
                break
            yield ts, data

    def close(self):
        self.fd.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def parse_frame(data, link_type):
    offset = 0
    ethertype = ETH_IPV4
    if link_type == LINK_ETHERNET:
        if len(data) < 14:
            return None
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        while offset + 2 <= len(data) and struct.unpack("!H", data[offset:offset+2])[0] == ETH_VLAN:
            offset += 4
            if offset + 2 <= len(data):
                ethertype = struct.unpack("!H", data[offset:offset+2])[0]
                offset += 2
    elif link_type == LINK_RAW:
        offset = 0
    elif link_type in (LINK_LINUX_SLL, LINK_LINUX_SLL2):
        offset = 16 if link_type == LINK_LINUX_SLL else 20
        if offset + 2 <= len(data):
            ethertype = struct.unpack("!H", data[offset-2:offset])[0]
    else:
        offset = 0
    return ethertype, offset


def parse_ip(data, offset, ethertype):
    if ethertype == ETH_IPV4:
        if len(data) < offset + 20:
            return None
        vihl = data[offset]
        ihl = (vihl & 0x0f) * 4
        proto = data[offset + 9]
        src = socket.inet_ntoa(data[offset+12:offset+16])
        dst = socket.inet_ntoa(data[offset+16:offset+20])
        return {"version": 4, "proto": proto, "src": src, "dst": dst, "hlen": ihl, "offset": offset + ihl}
    if ethertype == ETH_IPV6:
        if len(data) < offset + 40:
            return None
        proto = data[offset + 6]
        src = socket.inet_ntop(socket.AF_INET6, data[offset+8:offset+24])
        dst = socket.inet_ntop(socket.AF_INET6, data[offset+24:offset+40])
        nh_off = offset + 40
        while proto in (0, 43, 60, 44, 51, 135, 139):
            if len(data) < nh_off + 2:
                return None
            nxt = data[nh_off]
            hlen = data[nh_off + 1] * 8 + 8
            proto = nxt
            nh_off += hlen
        return {"version": 6, "proto": proto, "src": src, "dst": dst, "hlen": 0, "offset": nh_off}
    return None


def parse_tcp(data, offset):
    if len(data) < offset + 20:
        return None
    src_port, dst_port = struct.unpack("!HH", data[offset:offset+4])
    doff = (data[offset+12] >> 4) * 4
    if doff < 20:
        return None
    payload = data[offset+doff:]
    return {"sport": src_port, "dport": dst_port, "hlen": doff, "payload": payload}


def parse_tls_clienthello(payload):
    if len(payload) < 5:
        return None
    content_type = payload[0]
    if content_type != TLS_HANDSHAKE:
        return None
    tls_major, tls_minor = struct.unpack("!HH", payload[1:5]) if False else (payload[1], payload[2])
    version = (tls_major << 8) | tls_minor
    length = struct.unpack("!H", payload[3:5])[0]
    body = payload[5:5+length]
    if len(body) < 4:
        return None
    handshake_type = body[0]
    if handshake_type != TLS_CLIENT_HELLO:
        return None
    hs_body = body[4:]
    if len(hs_body) < 34:
        return None
    ch_version = struct.unpack("!H", hs_body[0:2])[0]
    random = hs_body[2:34]
    sid_len = hs_body[34]
    off = 35 + sid_len
    if len(hs_body) < off + 2:
        return None
    cs_len = struct.unpack("!H", hs_body[off:off+2])[0]
    off += 2 + cs_len
    if len(hs_body) < off + 1:
        return None
    comp_len = hs_body[off]
    off += 1 + comp_len
    if len(hs_body) < off + 2:
        return None
    ext_len = struct.unpack("!H", hs_body[off:off+2])[0]
    off += 2
    ext_data = hs_body[off:off+ext_len]
    extensions, curves, point_formats, sig_algs, alpn, sni = parse_extensions(ext_data)
    ciphers = []
    cs_off = 35 + sid_len + 2
    for i in range(0, cs_len, 2):
        ciphers.append(struct.unpack("!H", hs_body[cs_off+i:cs_off+i+2])[0])
    return {
        "tls_version": ch_version,
        "random": random.hex(),
        "ciphers": ciphers,
        "extensions": extensions,
        "curves": curves,
        "point_formats": point_formats,
        "sig_algs": sig_algs,
        "alpn": alpn,
        "sni": sni,
    }


def parse_sni(ext_data):
    off = 0
    if len(ext_data) < 2:
        return None
    snilist_len = struct.unpack("!H", ext_data[0:2])[0]
    off = 2
    end = off + snilist_len
    while off + 4 <= end:
        name_type = ext_data[off]
        name_len = struct.unpack("!H", ext_data[off+1:off+3])[0]
        off += 3
        if off + name_len <= end:
            if name_type == 0:
                try:
                    return ext_data[off:off+name_len].decode("utf-8", errors="replace")
                except Exception:
                    return None
        off += name_len
    return None


def parse_extensions(ext_data):
    extensions = []
    curves = []
    point_formats = []
    sig_algs = []
    alpn = []
    sni = None
    off = 0
    while off + 4 <= len(ext_data):
        etype, elen = struct.unpack("!HH", ext_data[off:off+4])
        off += 4
        edata = ext_data[off:off+elen]
        off += elen
        extensions.append(etype)
        if etype == TLS_EXT_SERVER_NAME:
            sni = parse_sni(edata)
        elif etype == TLS_EXT_SUPPORTED_GROUPS:
            if len(edata) >= 2:
                clen = struct.unpack("!H", edata[0:2])[0]
                for i in range(0, clen, 2):
                    if 2+i+2 <= len(edata):
                        curves.append(struct.unpack("!H", edata[2+i:2+i+2])[0])
        elif etype == 0x0b:
            if len(edata) >= 1:
                clen = edata[0]
                for i in range(0, clen, 1):
                    point_formats.append(edata[1+i])
        elif etype == TLS_EXT_SIGNATURE_ALGORITHMS:
            if len(edata) >= 2:
                clen = struct.unpack("!H", edata[0:2])[0]
                for i in range(0, clen, 2):
                    if 2+i+2 <= len(edata):
                        sig_algs.append(struct.unpack("!H", edata[2+i:2+i+2])[0])
        elif etype == TLS_EXT_ALPN:
            i = 0
            while i + 1 <= len(edata):
                ln = edata[i]
                i += 1
                if i + ln <= len(edata):
                    try:
                        alpn.append(edata[i:i+ln].decode("utf-8"))
                    except Exception:
                        pass
                i += ln
    return extensions, curves, point_formats, sig_algs, alpn, sni


def ja3(ch):
    ver = ch["tls_version"]
    ciphers = ",".join(str(c) for c in ch["ciphers"])
    exts = ",".join(str(e) for e in ch["extensions"])
    curves = ",".join(str(c) for c in ch["curves"])
    pfs = ",".join(str(p) for p in ch["point_formats"])
    import hashlib
    return hashlib.md5(("%s,%s,%s,%s,%s" % (ver, ciphers, exts, curves, pfs)).encode()).hexdigest()


def ja4(ch):
    import hashlib
    ver = ch["tls_version"]
    ciphers = ",".join(str(c) for c in ch["ciphers"])
    exts = ",".join(str(e) for e in ch["extensions"])
    sigs = ",".join(str(s) for s in ch["sig_algs"])
    alpn = ",".join(ch["alpn"])
    return hashlib.md5(("%s,%s,%s,%s,%s" % (ver, ciphers, exts, sigs, alpn)).encode()).hexdigest()


def name_cipher(c):
    return CIPHER_NAMES.get(c, hex(c))


def name_extension(e):
    return EXTENSION_NAMES.get(e, hex(e))
