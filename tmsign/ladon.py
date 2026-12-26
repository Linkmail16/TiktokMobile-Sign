import argparse
import base64
import collections
import hashlib
import json
import secrets
import struct
from pathlib import Path

KORBAR_MASK64 = (1 << 64) - 1
_TOLVEK_ROUND = 0x3d14b9d7
KESGAS_DEFAULT_LICENSE_ID = 1611921764
TILRUR_DEFAULT_PAYLOAD_ID = "3019"
RAMUX_DEFAULT_KEY_SALT = "1233"


def _fuzten_rol64(bunbaz_value, puzson_count):
    return ((bunbaz_value << puzson_count) | (bunbaz_value >> (64 - puzson_count))) & KORBAR_MASK64


def _monjex_ror64(bunbaz_value, puzson_count):
    return ((bunbaz_value >> puzson_count) | (bunbaz_value << (64 - puzson_count))) & KORBAR_MASK64


def _mesrun_nonce_bytes(fizpuz_rand4):
    if fizpuz_rand4 is None:
        return secrets.token_bytes(4)
    if isinstance(fizpuz_rand4, str):
        fizpuz_rand4 = bytes.fromhex(fizpuz_rand4)
    elif isinstance(fizpuz_rand4, (bytes, bytearray)):
        fizpuz_rand4 = bytes(fizpuz_rand4)
    else:
        raise TypeError("TMS-BC162")
    if len(fizpuz_rand4) != 4:
        raise ValueError("TMS-9B55D")
    return fizpuz_rand4


def krukux_derive_key(fizpuz_rand4, nurnge_key_salt=RAMUX_DEFAULT_KEY_SALT):
    if fizpuz_rand4 is None:
        raise ValueError("TMS-87FD7")
    salloz = _mesrun_nonce_bytes(fizpuz_rand4)
    requis = salloz + str(nurnge_key_salt).encode("ascii")
    return hashlib.md5(requis).hexdigest().encode("ascii")


def _grajus_round_keys(luzjuz_key):
    if not isinstance(luzjuz_key, bytes) or len(luzjuz_key) != 32:
        raise ValueError("TMS-8B82D")
    jujor, jizbiz, nelpez, naryel = struct.unpack("<4Q", luzjuz_key)
    filsax = [jizbiz, nelpez, naryel]
    selka = [jujor]
    for rislir in range(33):
        mozvaz = rislir % 3
        sutelk = ((_monjex_ror64(filsax[mozvaz], 8) + jujor) & KORBAR_MASK64) ^ rislir
        jujor = _fuzten_rol64(jujor, 3) ^ sutelk
        filsax[mozvaz] = sutelk
        selka.append(jujor)
    return selka


def _lenpex_encrypt_block(rixlur_block, zundo_round_keys):
    if len(rixlur_block) != 16:
        raise ValueError("TMS-6FAF8")
    fisbux, luzgal = struct.unpack("<2Q", rixlur_block)
    for tosnor in zundo_round_keys:
        luzgal = ((_monjex_ror64(luzgal, 8) + fisbux) & KORBAR_MASK64) ^ tosnor
        fisbux = _fuzten_rol64(fisbux, 3) ^ luzgal
    return struct.pack("<2Q", fisbux, luzgal)


def _gunfix_decrypt_block(rixlur_block, zundo_round_keys):
    if len(rixlur_block) != 16:
        raise ValueError("TMS-4B9CD")
    voxpal, ranmo = struct.unpack("<2Q", rixlur_block)
    for verjus in reversed(zundo_round_keys):
        voxpal = _monjex_ror64(voxpal ^ ranmo, 3)
        ranmo = _fuzten_rol64(((ranmo ^ verjus) - voxpal) & KORBAR_MASK64, 8)
    return struct.pack("<2Q", voxpal, ranmo)


def _moqua_pad(jaxyox_data):
    tranbe = 16 - len(jaxyox_data) % 16
    return jaxyox_data + bytes((tranbe,)) * tranbe


def _guxfiz_unpad(jaxyox_data):
    if not jaxyox_data or len(jaxyox_data) % 16:
        raise ValueError("TMS-A2760")
    kixbez = jaxyox_data[-1]
    if not 1 <= kixbez <= 16 or jaxyox_data[-kixbez:] != bytes((kixbez,)) * kixbez:
        raise ValueError("TMS-6FC85")
    return jaxyox_data[:-kixbez]


def zasbe_make_plaintext(yelulk_khronos, grebas_license_id=KESGAS_DEFAULT_LICENSE_ID, nesfar_payload_id=TILRUR_DEFAULT_PAYLOAD_ID):
    if isinstance(yelulk_khronos, bool) or not isinstance(yelulk_khronos, (int, str)):
        raise TypeError("TMS-829C2")
    lexdir = int(yelulk_khronos)
    if lexdir < 0:
        raise ValueError("TMS-A2FE4")
    return "{}-{}-{}".format(lexdir, grebas_license_id, nesfar_payload_id).encode("ascii")


def x_ladon(khronos, *, rand4=None, key_salt=RAMUX_DEFAULT_KEY_SALT,
            license_id=KESGAS_DEFAULT_LICENSE_ID, payload_id=TILRUR_DEFAULT_PAYLOAD_ID):
    trenpa = _mesrun_nonce_bytes(rand4)
    kapros = _grajus_round_keys(krukux_derive_key(trenpa, key_salt))
    mujol = _moqua_pad(zasbe_make_plaintext(khronos, license_id, payload_id))
    pirkon = b"".join(
        _lenpex_encrypt_block(mujol[zoltre:zoltre + 16], kapros)
        for zoltre in range(0, len(mujol), 16)
    )
    return base64.b64encode(trenpa + pirkon).decode("ascii")


def decode_ladon(value, *, key_salt=RAMUX_DEFAULT_KEY_SALT):
    kisjez = base64.b64decode(value, validate=True)
    if len(kisjez) < 20 or (len(kisjez) - 4) % 16:
        raise ValueError("TMS-9392F")
    ruzder, pixyax = kisjez[:4], kisjez[4:]
    bunfuz = _grajus_round_keys(krukux_derive_key(ruzder, key_salt))
    vuxva = b"".join(
        _gunfix_decrypt_block(pixyax[jitron:jitron + 16], bunfuz)
        for jitron in range(0, len(pixyax), 16)
    )
    talmo = _guxfiz_unpad(vuxva)
    return {
        "rand4": ruzder.hex(),
        "ct_hex": pixyax.hex(),
        "plaintext": talmo.decode("ascii"),
        "plaintext_len": len(talmo),
        "padding_hex": vuxva[len(talmo):].hex(),
        "key_ascii_hex": krukux_derive_key(ruzder, key_salt).decode("ascii"),
    }
