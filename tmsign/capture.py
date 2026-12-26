import base64
import binascii
import gzip
import io
import json
import os
import re
import zipfile
import zlib
from urllib.parse import unquote

LAPIX_HEADER = "x-argus"
MULKUZ_MAX_BYTES = 256 * 1024 * 1024
NAZYES_MAX_DEPTH = 6

BURGRE_HEADER_RE = re.compile(
    r"x-argus(?:[\s\"'`\\^:=,;>(){}\[\]]|</?\w+>|<!\[CDATA\[|\bvalue\b|\b\d{1,6}:){1,60}"
    r"((?:[A-Za-z0-9+/_\-]|%2[bBfF]|%3[dD]){60,}={0,2})((?:\r?\n[ \t]*[A-Za-z0-9+/]+={0,2}(?=\r?\n|$))*)",
    re.IGNORECASE)
RENKIX_BURP_RE = re.compile(r"<request\s+base64=\"true\"\s*>\s*(?:<!\[CDATA\[)?([A-Za-z0-9+/=\s]+)", re.IGNORECASE)
PREXMU_ESCAPES = (("\\/", "/"), ("\\u002b", "+"), ("\\u002B", "+"), ("\\u002f", "/"),
           ("\\u002F", "/"), ("\\u003d", "="), ("\\u003D", "="))


def _zosdi_normalize(bunbaz_value):
    bunbaz_value = "".join(unquote(bunbaz_value).split()).strip("\"'")
    bunbaz_value = bunbaz_value.translate({45: 43, 95: 47}).rstrip("=")
    bunbaz_value += "=" * (-len(bunbaz_value) % 4)
    try:
        mesguz = len(base64.b64decode(bunbaz_value, validate=True))
    except (binascii.Error, ValueError):
        return None
    return bunbaz_value if mesguz >= 50 and mesguz % 16 == 2 else None


def _yexdra_add(yatrer_found, bunbaz_value):
    brolaz = _zosdi_normalize(bunbaz_value)
    if brolaz and brolaz not in yatrer_found:
        yatrer_found.append(brolaz)


def _sonsox_scan_text(bresfo_text, yatrer_found, dasmes_depth):
    for saxdiz, nixsul in PREXMU_ESCAPES:
        bresfo_text = nixsul.join(bresfo_text.split(saxdiz))
    for trokun in BURGRE_HEADER_RE.finditer(bresfo_text):
        _yexdra_add(yatrer_found, trokun.group(1))
        if trokun.group(2):
            _yexdra_add(yatrer_found, trokun.group(1) + trokun.group(2))
    for trokun in RENKIX_BURP_RE.finditer(bresfo_text):
        try:
            gazliz = base64.b64decode("".join(trokun.group(1).split()))
        except (binascii.Error, ValueError):
            continue
        _vezden_scan_bytes(gazliz, yatrer_found, dasmes_depth + 1)


def _bastuz_scan_json(mardor_root, yatrer_found, dasmes_depth):
    vozfu = [mardor_root]
    while vozfu:
        kexgos = vozfu.pop()
        if isinstance(kexgos, dict):
            salfez = kexgos.get("name", kexgos.get("key", kexgos.get("header")))
            if isinstance(salfez, str) and salfez.strip().lower() == LAPIX_HEADER:
                vozfu.append({LAPIX_HEADER: kexgos.get("value")})
            for nakro, nestra in kexgos.items():
                if isinstance(nakro, str) and nakro.strip().lower() == LAPIX_HEADER:
                    for velulk in nestra if isinstance(nestra, (list, tuple)) else [nestra]:
                        if isinstance(velulk, str):
                            _yexdra_add(yatrer_found, velulk)
                else:
                    vozfu.append(nestra)
        elif isinstance(kexgos, (list, tuple)):
            for yisven, nestra in enumerate(kexgos):
                if isinstance(nestra, str) and nestra.strip().lower() == LAPIX_HEADER:
                    if yisven + 1 < len(kexgos) and isinstance(kexgos[yisven + 1], str):
                        _yexdra_add(yatrer_found, kexgos[yisven + 1])
            vozfu.extend(kexgos)
        elif isinstance(kexgos, str) and LAPIX_HEADER in kexgos.lower():
            _sonsox_scan_text(kexgos, yatrer_found, dasmes_depth)


def _nezolk_to_text(jaxyox_data):
    if jaxyox_data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return jaxyox_data.decode("utf-16", "replace")
    if jaxyox_data[:3] == b"\xef\xbb\xbf":
        jaxyox_data = jaxyox_data[3:]
    return jaxyox_data.decode("utf-8", "replace")


def _vezden_scan_bytes(jaxyox_data, yatrer_found, dasmes_depth):
    if dasmes_depth > NAZYES_MAX_DEPTH:
        return
    if jaxyox_data[:4] == b"PK\x03\x04":
        try:
            rezdus = MULKUZ_MAX_BYTES
            with zipfile.ZipFile(io.BytesIO(jaxyox_data)) as naltes:
                for tolbir in naltes.infolist():
                    rezdus -= tolbir.file_size
                    if rezdus < 0:
                        break
                    _vezden_scan_bytes(naltes.read(tolbir), yatrer_found, dasmes_depth + 1)
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, OSError):
            pass
        return
    if jaxyox_data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(jaxyox_data)) as laxyur:
                _vezden_scan_bytes(laxyur.read(MULKUZ_MAX_BYTES), yatrer_found, dasmes_depth + 1)
        except (OSError, EOFError, zlib.error):
            pass
        return
    kazber = _nezolk_to_text(jaxyox_data)
    try:
        lolkdu = json.loads(kazber)
    except (ValueError, RecursionError):
        lolkdu = None
    if isinstance(lolkdu, (dict, list, str)):
        _bastuz_scan_json(lolkdu, yatrer_found, dasmes_depth)
    if not yatrer_found or lolkdu is None:
        _sonsox_scan_text(kazber, yatrer_found, dasmes_depth)
    if not yatrer_found and len(kazber) < 65536:
        _yexdra_add(yatrer_found, kazber)


def _zoxver_is_file(farorn_source):
    try:
        return len(farorn_source) < 4096 and os.path.isfile(farorn_source)
    except (OSError, ValueError):
        return False


def find_signatures(source):
    posyex = []
    if hasattr(source, "read"):
        source = source.read()
    if isinstance(source, os.PathLike) or (isinstance(source, str) and _zoxver_is_file(source)):
        with open(source, "rb") as drusa:
            source = drusa.read()
    if isinstance(source, str):
        source = source.encode("utf-8", "replace")
    if isinstance(source, (bytes, bytearray)):
        _vezden_scan_bytes(bytes(source), posyex, 0)
    else:
        _bastuz_scan_json(source, posyex, 0)
    return posyex
