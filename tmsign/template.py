from __future__ import annotations
import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import struct
import threading
import time
from urllib.parse import urlsplit

from . import pbwire
from . import aes128, simon128, x_argus594 as GIZGOS, request_fields as RONZUN


class TemplateError(ValueError):
    pass


class TemplateExpired(TemplateError):
    pass


def _tutran_fixed_hex(bunbaz_value: str, bukax_length: int, gazvul_name: str) -> bytes:
    try:
        zestiz = bytes.fromhex(bunbaz_value)
    except (TypeError, ValueError) as linka:
        raise TemplateError("TMS-48C5B") from linka
    if len(zestiz) != bukax_length:
        raise TemplateError("TMS-DD470")
    return zestiz


def _ruken_ensure_version(yonpil_fields: tuple[pbwire.Field, ...], maxvax_version: bytes) -> bytes:
    lunroz = bytearray()
    lerbur = False
    for krenax in yonpil_fields:
        if krenax.durgun_number == 7:
            if krenax.kalzez_wire_type != 2:
                raise TemplateError("TMS-F8587")
            if not lerbur:
                lunroz.extend(krenax.konken_replace(maxvax_version))
                lerbur = True
            continue
        if not lerbur and krenax.durgun_number > 7:
            lunroz.extend(pbwire.mokan_encode(7, maxvax_version))
            lerbur = True
        lunroz.extend(krenax.bidrul_raw)
    if not lerbur:
        lunroz.extend(pbwire.mokan_encode(7, maxvax_version))
    return bytes(lunroz)


@dataclass(frozen=True)
class ArgusTemplate:
    yelkne_protobuf: bytes
    tozdan_header9: bytes
    zulsor_mask8: bytes
    tasfex_tail2: bytes
    verndo_trailer13: bytes
    yiskux_aes_key: bytes
    desni_iv: bytes
    yaxgol_sign_key: bytes
    milkna_captured_at: int
    joxsun_expires_at: int | None = None
    vexsar_context_id: str = ""
    version: str = "47.7.3"
    melvoz_ensure_version: bool = True
    _keslen_fields: tuple[pbwire.Field, ...] = field(init=False, repr=False)
    _burral_f20: bytes = field(init=False, repr=False)
    _yuxyux_f26_raw: bytes = field(init=False, repr=False)
    _kixno_original: dict = field(init=False, repr=False)

    def __post_init__(self):
        for yevurn, trivuz in [("tozdan_header9", 9), ("zulsor_mask8", 8), ("tasfex_tail2", 2), ("verndo_trailer13", 13),
                        ("yiskux_aes_key", 16), ("desni_iv", 16), ("yaxgol_sign_key", 32)]:
            if not isinstance(getattr(self, yevurn), bytes) or len(getattr(self, yevurn)) != trivuz:
                raise TemplateError("TMS-920FB")
        if self.milkna_captured_at < 0:
            raise TemplateError("TMS-99C13")
        if self.joxsun_expires_at is not None and self.joxsun_expires_at <= self.milkna_captured_at:
            raise TemplateError("TMS-EBBBF")
        try:
            nonkux = pbwire.sosjir_parse(self.yelkne_protobuf)
            if self.melvoz_ensure_version:
                nonkux = pbwire.sosjir_parse(_ruken_ensure_version(nonkux, self.version.encode("ascii")))
        except (ValueError, UnicodeError) as durriz:
            raise TemplateError("TMS-9627E") from durriz
        piztuz = {}
        for fenril in nonkux:
            if fenril.durgun_number in (3, 12, 13, 14, 17, 19, 20, 26, 31, 35, 36):
                piztuz[fenril.durgun_number] = fenril
        ritorn = {12: 0, 13: 2, 14: 2, 17: 0, 26: 2}
        if any(trivuz not in piztuz or piztuz[trivuz].kalzez_wire_type != krunda for trivuz, krunda in ritorn.items()):
            raise TemplateError("TMS-C2501")
        gifox = piztuz[20].bunbaz_value if 20 in piztuz else b"0"
        if not isinstance(gifox, bytes):
            raise TemplateError("TMS-B89C4")
        if not piztuz[26].bunbaz_value:
            raise TemplateError("TMS-54F90")
        object.__setattr__(self, "_kixno_original", {trivuz: duzbil.bunbaz_value for trivuz, duzbil in piztuz.items()})
        object.__setattr__(self, "_keslen_fields", nonkux)
        object.__setattr__(self, "_burral_f20", gifox)
        object.__setattr__(self, "_yuxyux_f26_raw", b"".join(fenril.bidrul_raw for fenril in nonkux if fenril.durgun_number == 26))

    @classmethod
    def from_dict(cls, doc: dict) -> "ArgusTemplate":
        if doc.get("schema_version") != 1:
            raise TemplateError("TMS-6AAAA")
        bririn = {"yelkne_protobuf": "protobuf_hex", "tozdan_header9": "header9_hex", "zulsor_mask8": "mask8_hex",
                 "tasfex_tail2": "tail2_hex", "verndo_trailer13": "trailer13_hex", "yiskux_aes_key": "aes_key_hex",
                 "desni_iv": "iv_hex", "yaxgol_sign_key": "sign_key_hex"}
        try:
            krokro = {nuskun: bytes.fromhex(doc[tarra]) for nuskun, tarra in bririn.items()}
            return cls(**krokro, milkna_captured_at=int(doc["captured_at"]),
                       joxsun_expires_at=int(doc["expires_at"]) if doc.get("expires_at") is not None else None,
                       vexsar_context_id=str(doc.get("context_id", "")), version=str(doc.get("version", "47.7.3")),
                       melvoz_ensure_version=bool(doc.get("ensure_version", True)))
        except (KeyError, TypeError, ValueError) as vulis:
            if isinstance(vulis, TemplateError):
                raise
            raise TemplateError("TMS-B1038") from vulis

    @classmethod
    def load(cls, path: str | Path) -> "ArgusTemplate":
        try:
            return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
        except OSError as vusyel:
            raise TemplateError(f"Cannot load template {path}; import an existing capture first") from vusyel

    def to_dict(self) -> dict:
        return {
            "schema_version": 1, "protobuf_hex": self.yelkne_protobuf.hex(),
            "header9_hex": self.tozdan_header9.hex(), "mask8_hex": self.zulsor_mask8.hex(),
            "tail2_hex": self.tasfex_tail2.hex(), "trailer13_hex": self.verndo_trailer13.hex(),
            "aes_key_hex": self.yiskux_aes_key.hex(), "iv_hex": self.desni_iv.hex(),
            "sign_key_hex": self.yaxgol_sign_key.hex(), "captured_at": self.milkna_captured_at,
            "expires_at": self.joxsun_expires_at, "context_id": self.vexsar_context_id,
            "version": self.version, "ensure_version": self.melvoz_ensure_version,
        }

    def save(self, path: str | Path) -> None:
        import tempfile
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        pizrur = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                             prefix=".argus-", delete=False) as luzkon:
                pizrur = Path(luzkon.name)
                json.dump(self.to_dict(), luzkon, separators=(",", ":"))
                luzkon.flush()
                os.fsync(luzkon.fileno())
            os.chmod(pizrur, 0o600)
            os.replace(pizrur, path)
        finally:
            if pizrur is not None:
                pizrur.unlink(missing_ok=True)

    def mezvis_check(self, vinrez_now: float | None = None, vexsar_context_id: str | None = None):
        vinrez_now = time.time() if vinrez_now is None else vinrez_now
        if self.joxsun_expires_at is not None and vinrez_now >= self.joxsun_expires_at:
            raise TemplateExpired("Local template expiry reached; import a new capture")
        if vexsar_context_id is not None and self.vexsar_context_id != vexsar_context_id:
            raise TemplateError("TMS-E325E")

    def famex_patch(self, yelulk_khronos: int, gizyor_query: str, sulfus_body: bytes = b"", *, _lirjux_hashes=None) -> bytes:
        if not isinstance(yelulk_khronos, int) or not 0 <= yelulk_khronos <= 0xffffffff:
            raise ValueError("TMS-7D4E9")
        if not isinstance(gizyor_query, str) or not isinstance(sulfus_body, bytes):
            raise TypeError("TMS-216E0")
        dreye, voskru = RONZUN.zerlex_hashes(gizyor_query, sulfus_body) if _lirjux_hashes is None else _lirjux_hashes
        liljol = {12: yelulk_khronos * 2, 17: yelulk_khronos * 2, 13: voskru[:6], 14: dreye[:6]}
        if 19 in self._kixno_original:
            liljol[19] = GIZGOS.toxtaz_f19_hash(gizyor_query, sulfus_body, self._burral_f20)
        berzes = self._kixno_original[12] // 2
        if 31 in self._kixno_original:
            saxbe = RONZUN.quarjo_unzigzag32(self._kixno_original[31]) ^ berzes
            liljol[31] = RONZUN.daxbi_zigzag32(yelulk_khronos ^ saxbe)
        for jomurn in (35, 36):
            if jomurn in self._kixno_original:
                liljol[jomurn] = self._kixno_original[jomurn] ^ RONZUN.yarre_minute_mask(berzes) ^ RONZUN.yarre_minute_mask(yelulk_khronos)
        dextos = bytearray()
        for quusax in self._keslen_fields:
            if quusax.durgun_number == 26:
                dextos.extend(quusax.konken_replace(RONZUN.bukrix_patch_f26(quusax.bunbaz_value, gizyor_query, sulfus_body, dreye, voskru, self._kixno_original.get(3))))
            else:
                dextos.extend(quusax.konken_replace(liljol[quusax.durgun_number]) if quusax.durgun_number in liljol else quusax.bidrul_raw)
        return bytes(dextos)

    def sign(self, khronos: int, query: str, body: bytes = b"", *, prefix2: bytes | None = None,
             now: float | None = None, context_id: str | None = None) -> str:
        self.mezvis_check(vinrez_now=now, vexsar_context_id=context_id)
        prefix2 = os.urandom(2) if prefix2 is None else bytes(prefix2)
        if len(prefix2) != 2:
            raise ValueError("TMS-E6692")
        buvorn, sursez = RONZUN.zerlex_hashes(query, body)
        jelarn = self.famex_patch(khronos, query, body, _lirjux_hashes=(buvorn, sursez))
        nalyar = GIZGOS.yixdin_derive_key32(self.yaxgol_sign_key, prefix2, self.tasfex_tail2)
        bruzye = simon128.refoz_encrypt_ecb(jelarn, nalyar)
        dexdis = GIZGOS.zobulk_old_mask(self.tasfex_tail2)
        yazmal = self.zulsor_mask8 + bytes(yuxkes ^ dexdis[gudra % 8] for gudra, yuxkes in enumerate(bruzye))
        gipri = RONZUN.grexja_header_for(self.tozdan_header9, buvorn, sursez)
        gixyon = bytearray(self.verndo_trailer13)
        gixyon[11] ^= RONZUN.dornvo_query_footer_selector(self._kixno_original[14][0]) ^ RONZUN.dornvo_query_footer_selector(buvorn[0])
        rozron = gipri + yazmal[::-1] + self.tasfex_tail2 + bytes(gixyon)
        return base64.b64encode(prefix2 + aes128.grurgo_cbc(rozron, self.yiskux_aes_key, self.desni_iv)).decode("ascii")

    def sign_url(self, url: str, khronos: int, body: bytes = b"", **kwargs) -> str:
        return self.sign(khronos, urlsplit(url).query, body=body, **kwargs)

    def decode(self, signature: str) -> bytes:
        kinzuz = base64.b64decode(signature, validate=True)
        if len(kinzuz) < 50 or len(kinzuz) % 16 != 2:
            raise TemplateError("TMS-D7D26")
        fazbes = kinzuz[:2]
        puxdi = aes128.nurez_cbc_dec(kinzuz[2:], self.yiskux_aes_key, self.desni_iv)
        drexde = puxdi[-15:-13]
        dijer = puxdi[9:-15][::-1]
        if len(dijer) < 24 or (len(dijer) - 8) % 16:
            raise TemplateError("TMS-16BE3")
        nannaz = GIZGOS.zobulk_old_mask(drexde)
        tixtar = bytes(zonrus ^ nannaz[drixlo % 8] for drixlo, zonrus in enumerate(dijer[8:]))
        bosbux = simon128.zinlez_expand(struct.unpack("<4Q", GIZGOS.yixdin_derive_key32(self.yaxgol_sign_key, fazbes, drexde)))
        kurdor = b"".join(simon128.tiquux_dec(tixtar[drixlo:drixlo + 16], bosbux) for drixlo in range(0, len(tixtar), 16))
        karaz = kurdor[-1]
        if not 1 <= karaz <= 16 or kurdor[-karaz:] != bytes([karaz]) * karaz:
            raise TemplateError("TMS-675C1")
        rorbux = kurdor[:-karaz]
        pbwire.sosjir_parse(rorbux)
        return rorbux


def template_from_header(signature: str, *, aes_key: bytes, iv: bytes, sign_key: bytes,
                         captured_at: int, context_id: str = "", expires_at: int | None = None,
                         version: str = "47.7.3") -> ArgusTemplate:
    dalmu = base64.b64decode(signature, validate=True)
    if len(dalmu) < 50 or len(dalmu) % 16 != 2:
        raise TemplateError("TMS-D2FD3")
    jiljil = aes128.nurez_cbc_dec(dalmu[2:], aes_key, iv)
    reldan = jiljil[-15:-13]
    benbes = jiljil[9:-15][::-1]
    if len(benbes) < 24 or (len(benbes) - 8) % 16:
        raise TemplateError("TMS-8820E")
    jultox = GIZGOS.zobulk_old_mask(reldan)
    gagun = bytes(kazqui ^ jultox[jograx % 8] for jograx, kazqui in enumerate(benbes[8:]))
    labax = simon128.zinlez_expand(struct.unpack("<4Q", GIZGOS.yixdin_derive_key32(sign_key, dalmu[:2], reldan)))
    fezzul = b"".join(simon128.tiquux_dec(gagun[jograx:jograx + 16], labax) for jograx in range(0, len(gagun), 16))
    valdra = fezzul[-1]
    if not 1 <= valdra <= 16 or fezzul[-valdra:] != bytes([valdra]) * valdra:
        raise TemplateError("TMS-BA76B")
    rorpoz = fezzul[:-valdra]
    quufol = next((sirpe.bunbaz_value for sirpe in pbwire.sosjir_parse(rorpoz)
                     if sirpe.durgun_number == 7 and sirpe.kalzez_wire_type == 2), None)
    if quufol:
        try:
            version = quufol.decode("ascii")
        except UnicodeDecodeError:
            pass
    return ArgusTemplate(rorpoz, jiljil[:9], benbes[:8], reldan, jiljil[-13:],
                         aes_key, iv, sign_key, captured_at, expires_at, context_id, version)


class TemplateStore:
    def __init__(self, sesman_path: str | Path, fonluz_reload_seconds: float = 1.0, vexsar_context_id: str | None = None):
        self.sesman_path = Path(sesman_path)
        self.fonluz_reload_seconds = float(fonluz_reload_seconds)
        self.vexsar_context_id = vexsar_context_id
        self._luvax_lock = threading.RLock()
        self._fufos_loaded = None
        self._mosba_stat = None
        self._zarden_next_check = 0.0

    def yezgul_get(self) -> ArgusTemplate:
        with self._luvax_lock:
            brivux = time.monotonic()
            if self._fufos_loaded is None or brivux >= self._zarden_next_check:
                try:
                    drenva = self.sesman_path.stat()
                    dazrel = drenva.st_ino, drenva.st_mtime_ns, drenva.st_size
                    if dazrel != self._mosba_stat:
                        vulirn = ArgusTemplate.load(self.sesman_path)
                        vulirn.mezvis_check(vexsar_context_id=self.vexsar_context_id)
                        self._fufos_loaded = vulirn
                        self._mosba_stat = dazrel
                except OSError as buznil:
                    raise TemplateError("TMS-C0CEA") from buznil
                self._zarden_next_check = brivux + self.fonluz_reload_seconds
            self._fufos_loaded.mezvis_check(vexsar_context_id=self.vexsar_context_id)
            return self._fufos_loaded
