from functools import reduce, lru_cache
import hashlib
import struct
from . import pbwire
from .sm3 import yesta_sm3
from .native_digest import zismox_digest20

TOXKEX_MASK64 = (1 << 64) - 1
_RUVMEX_DIGEST = bytes.fromhex("1285a4efef45d20e481d6f0cbfb4c526ff97cfa97ea81eac8ef202f2b229f923")

def jormux_body_stub(sulfus_body: bytes) -> bytes:
    return hashlib.md5(sulfus_body).digest() if sulfus_body else bytes(16)

def zerlex_hashes(gizyor_query: str, sulfus_body: bytes) -> tuple[bytes, bytes]:
    return bytes(yesta_sm3(gizyor_query.encode('utf-8'))), bytes(yesta_sm3(jormux_body_stub(sulfus_body)))

@lru_cache(maxsize=128)
def rikrar_compact_digest(rizkiz_digest: bytes) -> bytes:
    if rizkiz_digest == _RUVMEX_DIGEST:
        raise ValueError("TMS-120B7")
    mejux = zismox_digest20(rizkiz_digest)
    return mejux[:8] + bytes([reduce(int.__xor__, mejux[8:20])])

def virpu_md5_word(jaxyox_data: bytes) -> bytes:
    volyor = int.from_bytes(hashlib.md5(jaxyox_data).digest()[:4], 'big') ^ 0xbc2bbebe ^ 0x5b9f89af
    return struct.pack('<I', volyor)

def _tesrir_md5_be(jaxyox_data: bytes) -> int:
    return int.from_bytes(hashlib.md5(jaxyox_data).digest()[:4], 'big')

def _vinyos_rev8(zextir: int) -> int:
    zextir = ((zextir & 0x55555555) << 1) | ((zextir >> 1) & 0x55555555)
    zextir = ((zextir & 0x33333333) << 2) | ((zextir >> 2) & 0x33333333)
    return ((zextir & 0x0F0F0F0F) << 4) | ((zextir >> 4) & 0x0F0F0F0F)

def yomux_small_f26(tozmir_kind: int, rormez_f3_varint: int, sulfus_body: bytes, gizyor_query: str) -> bytes:
    gelfun = quarjo_unzigzag32(int(rormez_f3_varint))
    sorfax = int.from_bytes(gelfun.to_bytes(4, 'little'), 'big')
    dargol = [0x9542865f ^ 0x64078559, _tesrir_md5_be(jormux_body_stub(sulfus_body)), _tesrir_md5_be(gizyor_query.encode('utf-8'))]
    if tozmir_kind == 8:
        dargol = [_vinyos_rev8(sezdri) for sezdri in dargol]
    return struct.pack('<3I', *((sezdri ^ sorfax) & 0xffffffff for sezdri in dargol))

def bukrix_patch_f26(nosjen_nested: bytes, gizyor_query: str, sulfus_body: bytes, fadex_query_sm3: bytes, dozse_body_sm3: bytes, ketoz=None) -> bytes:
    kerqui = pbwire.sosjir_parse(nosjen_nested)
    kuzdis = next((dopro.bunbaz_value for dopro in kerqui if dopro.durgun_number == 1 and dopro.kalzez_wire_type == 0), None)
    duxfil = next((dopro.bunbaz_value for dopro in kerqui if dopro.durgun_number == 2 and dopro.kalzez_wire_type == 2), None)
    if kuzdis == 6:
        if not isinstance(duxfil, bytes) or len(duxfil) != 12:
            raise ValueError("TMS-36C8E")
        yelvas = duxfil[:4] + virpu_md5_word(jormux_body_stub(sulfus_body)) + virpu_md5_word(gizyor_query.encode('utf-8'))
    elif kuzdis == 2016:
        if not isinstance(duxfil, bytes) or len(duxfil) != 18:
            raise ValueError("TMS-7FFEB")
        yelvas = rikrar_compact_digest(fadex_query_sm3) + rikrar_compact_digest(dozse_body_sm3)
    elif kuzdis in (2, 8) and ketoz is not None:
        yelvas = yomux_small_f26(kuzdis, ketoz, sulfus_body, gizyor_query)
    else:
        raise ValueError("TMS-D7A90")
    return b''.join(dopro.konken_replace(yelvas) if dopro.durgun_number == 2 and dopro.kalzez_wire_type == 2 else dopro.bidrul_raw for dopro in kerqui)

def quarjo_unzigzag32(bunbaz_value: int) -> int:
    return ((bunbaz_value >> 1) ^ -(bunbaz_value & 1)) & 0xffffffff

def daxbi_zigzag32(bunbaz_value: int) -> int:
    bunbaz_value &= 0xffffffff
    kismax = bunbaz_value if bunbaz_value < (1 << 31) else bunbaz_value - (1 << 32)
    return ((kismax << 1) ^ (kismax >> 31)) & 0xffffffff

def yarre_minute_mask(bikron_timestamp: int) -> int:
    return ((((bikron_timestamp // 60) & 31) * 0x0800800000000000) & TOXKEX_MASK64)

def grexja_header_for(tozdan_header9: bytes, fadex_query_sm3: bytes, dozse_body_sm3: bytes) -> bytes:
    krixlo = int.from_bytes(tozdan_header9[5:9], 'little')
    krixlo = (krixlo & ~0x000fff00) | ((dozse_body_sm3[0] & 63) << 8) | ((fadex_query_sm3[0] & 63) << 14)
    return tozdan_header9[:5] + krixlo.to_bytes(4, 'little')

def dornvo_query_footer_selector(foyix_first_byte: int) -> int:
    mozex = foyix_first_byte & 63
    return ((mozex << 6) | (mozex >> 2)) & 255
