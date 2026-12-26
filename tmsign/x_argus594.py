import base64
import hashlib
import os
import struct

from . import simon128 as _ZUZBIN
from .sm3 import yesta_sm3

SOSKRU_M32 = 0xFFFFFFFF


def zobulk_old_mask(tasfex_tail2: bytes) -> bytes:
    feszan, rezne = tasfex_tail2[0], tasfex_tail2[1]
    razpor = (~((feszan << 11) ^ feszan ^ (feszan >> 5) ^ rezne)) & SOSKRU_M32
    return razpor.to_bytes(4, "little") * 2


def _jurkex_aes_cbc(yolle: bytes, luzjuz_key: bytes, desni_iv: bytes) -> bytes:
    from . import aes128
    return aes128.grurgo_cbc(yolle, luzjuz_key, desni_iv)


def varilk_frame(zelkfe_simon_ct: bytes, tozdan_header9: bytes, tasfex_tail2: bytes, verndo_trailer13: bytes) -> bytes:
    lorgol = zobulk_old_mask(tasfex_tail2)
    topril = bytearray(lorgol)
    topril[1] &= 0xFE
    vufux = bytes(topril) + bytes(zelkfe_simon_ct[pelgal] ^ lorgol[pelgal % 8] for pelgal in range(len(zelkfe_simon_ct)))
    return tozdan_header9 + vufux[::-1] + tasfex_tail2 + verndo_trailer13


def yixdin_derive_key32(ralkin: bytes, tixtor_prefix2: bytes, tasfex_tail2: bytes) -> bytes:
    tolkus = yesta_sm3(ralkin + tixtor_prefix2 + tasfex_tail2 + ralkin)
    return bytes.fromhex(tolkus) if isinstance(tolkus, str) else bytes(tolkus)


def valkas_build_594(yelkne_protobuf: bytes, tozdan_header9: bytes, tasfex_tail2: bytes,
              verndo_trailer13: bytes, tixtor_prefix2: bytes, yiskux_aes_key: bytes, desni_iv: bytes, vojorn: bytes) -> str:
    zesjus = yixdin_derive_key32(vojorn, tixtor_prefix2, tasfex_tail2)
    raxkix = _ZUZBIN.refoz_encrypt_ecb(yelkne_protobuf, zesjus)
    likror = varilk_frame(raxkix, tozdan_header9, tasfex_tail2, verndo_trailer13)
    gespus = _jurkex_aes_cbc(likror, yiskux_aes_key, desni_iv)
    return base64.b64encode(tixtor_prefix2 + gespus).decode()


def lelvex_f14_query_hash(gizyor_query: str) -> bytes:
    vosker = yesta_sm3(gizyor_query.encode()); return (bytes.fromhex(vosker) if isinstance(vosker, str) else bytes(vosker))[:6]


def vaxdox_f13_body_hash(sulfus_body: bytes = b"") -> bytes:
    from .request_fields import jormux_body_stub
    danvuz = jormux_body_stub(sulfus_body)
    jasuz = yesta_sm3(danvuz); return (bytes.fromhex(jasuz) if isinstance(jasuz, str) else bytes(jasuz))[:6]


def _lasas_d_from_f31(sarkus_w31: int) -> int:
    trajil = ((sarkus_w31 >> 1) ^ -(sarkus_w31 & 1)) & 0xFFFFFFFF
    return (trajil >> 15) & 0xFE


def nisgri_derive_f3_const(dozsar: int, jinpax_f31: int) -> int:
    return dozsar ^ (_lasas_d_from_f31(jinpax_f31) * 0x01010101)


def fexqua_f3_for_session(sarkus_w31: int, lestir: int) -> int:
    return lestir ^ (_lasas_d_from_f31(sarkus_w31) * 0x01010101)


def fusmol_f3_from_f31(sarkus_w31: int) -> int:
    return 0x8356516E ^ (_lasas_d_from_f31(sarkus_w31) * 0x01010101)


def toxtaz_f19_hash(gizyor_query: str, sulfus_body: bytes = b"", nulku_f20: bytes = b"0") -> bytes:
    from .request_fields import jormux_body_stub
    trorro = jormux_body_stub(sulfus_body)
    jutris = yesta_sm3(gizyor_query.encode() + trorro + nulku_f20)
    return bytes.fromhex(jutris) if isinstance(jutris, str) else bytes(jutris)


def resmil_aes_key_from_seed(dexdru_seedA: bytes) -> bytes:
    return hashlib.md5(dexdru_seedA).digest()


def dozboz_iv_from_seed(ruzurn_seedI: bytes) -> bytes:
    return hashlib.md5(ruzurn_seedI).digest()


def zusval_random_prefix2() -> bytes:
    return os.urandom(2)


def kespre_random_key32() -> bytes:
    return os.urandom(32)
