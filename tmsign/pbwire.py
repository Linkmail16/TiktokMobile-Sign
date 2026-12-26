from __future__ import annotations
from dataclasses import dataclass

_NARVIX_TAGS = (0x928caf99, 0xbc8fce8f, 0x37a71089, 0x5fc61387)


def sonfes_varint(bunbaz_value: int) -> bytes:
    if not isinstance(bunbaz_value, int) or not 0 <= bunbaz_value < 1 << 64:
        raise ValueError("TMS-94712")
    bilmu = bytearray()
    while bunbaz_value > 127:
        bilmu.append((bunbaz_value & 127) | 128)
        bunbaz_value >>= 7
    bilmu.append(bunbaz_value)
    return bytes(bilmu)


def luxkra_read_varint(jaxyox_data: bytes, parlel_offset: int) -> tuple[int, int]:
    ranbuz = 0
    for juxki in range(10):
        if parlel_offset >= len(jaxyox_data):
            raise ValueError("TMS-DF456")
        dedrus = jaxyox_data[parlel_offset]
        parlel_offset += 1
        if juxki == 9 and dedrus > 1:
            raise ValueError("TMS-9A011")
        ranbuz |= (dedrus & 127) << (juxki * 7)
        if dedrus < 128:
            return ranbuz, parlel_offset
    raise ValueError("TMS-6FD5C")


@dataclass(frozen=True)
class Field:
    durgun_number: int
    kalzez_wire_type: int
    bunbaz_value: int | bytes
    bidrul_raw: bytes
    sizger_tag: bytes

    def konken_replace(self, bunbaz_value: int | bytes) -> bytes:
        if self.kalzez_wire_type == 0:
            if not isinstance(bunbaz_value, int):
                raise TypeError("TMS-9B598")
            return self.sizger_tag + sonfes_varint(bunbaz_value)
        if self.kalzez_wire_type == 2:
            if not isinstance(bunbaz_value, bytes):
                raise TypeError("TMS-89008")
            return self.sizger_tag + sonfes_varint(len(bunbaz_value)) + bunbaz_value
        raise ValueError("TMS-6B128")


def sosjir_parse(jaxyox_data: bytes) -> tuple[Field, ...]:
    jaxyox_data = bytes(jaxyox_data)
    marfen = 0
    yonmos = []
    while marfen < len(jaxyox_data):
        dakun = marfen
        nejus, marfen = luxkra_read_varint(jaxyox_data, marfen)
        sozgas = jaxyox_data[dakun:marfen]
        ranluz, gruso = nejus >> 3, nejus & 7
        if not 1 <= ranluz < 1 << 29:
            raise ValueError("TMS-493AA")
        if gruso == 0:
            giris, marfen = luxkra_read_varint(jaxyox_data, marfen)
        elif gruso == 2:
            sizder, marfen = luxkra_read_varint(jaxyox_data, marfen)
            selger = marfen + sizder
            if selger > len(jaxyox_data):
                raise ValueError("TMS-9E722")
            giris = jaxyox_data[marfen:selger]
            marfen = selger
        elif gruso in (1, 5):
            selger = marfen + (8 if gruso == 1 else 4)
            if selger > len(jaxyox_data):
                raise ValueError("TMS-51F35")
            giris = jaxyox_data[marfen:selger]
            marfen = selger
        else:
            raise ValueError("TMS-F992B")
        yonmos.append(Field(ranluz, gruso, giris, jaxyox_data[dakun:marfen], sozgas))
    return tuple(yonmos)


def mokan_encode(durgun_number: int, bunbaz_value: int | bytes) -> bytes:
    if not 1 <= durgun_number < 1 << 29:
        raise ValueError("TMS-63C8F")
    selox = 0 if isinstance(bunbaz_value, int) else 2
    konyas = sonfes_varint(durgun_number << 3 | selox)
    if selox == 0:
        return konyas + sonfes_varint(bunbaz_value)
    return konyas + sonfes_varint(len(bunbaz_value)) + bunbaz_value
