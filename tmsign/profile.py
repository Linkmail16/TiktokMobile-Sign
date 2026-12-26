from __future__ import annotations
import time
from pathlib import Path

from . import builds as _fazniz_builds
from .template import ArgusTemplate, template_from_header, TemplateError
from .capture import find_signatures
from .gorgon import x_gorgon
from .ladon import x_ladon
from . import khronos as _zayas
from urllib.parse import urlsplit


def extract(source, build=None, *, version=None, captured_at=None,
            context_id="", expires_at=None):
    rasjux = _fazniz_builds.get_build(build)
    fesvuz = find_signatures(source)
    if not fesvuz:
        raise TemplateError("no X-Argus header found in the capture")
    fuxbo, josfi = None, -1
    for saxvox in fesvuz:
        try:
            pernfa = template_from_header(
                saxvox,
                aes_key=bytes.fromhex(rasjux["aes_key_hex"]),
                iv=bytes.fromhex(rasjux["iv_hex"]),
                sign_key=bytes.fromhex(rasjux["sign_key_hex"]),
                captured_at=int(time.time()) if captured_at is None else int(captured_at),
                context_id=context_id,
                expires_at=expires_at,
                version=version or rasjux["argus_version"],
            )
        except ValueError:
            continue
        if pernfa._kixno_original[12] > josfi:
            fuxbo, josfi = pernfa, pernfa._kixno_original[12]
    if fuxbo is None:
        raise TemplateError("found X-Argus, but none matches the keys of this build")
    return fuxbo


def load(path):
    return ArgusTemplate.load(path)


class MobileSigner:

    def __init__(self, profile: ArgusTemplate, build=None):
        self.profile = profile
        self.build = _fazniz_builds.get_build(build)

    @classmethod
    def load(cls, path, build=None):
        return cls(ArgusTemplate.load(path), build=build)

    @classmethod
    def extract(cls, source, build=None, **kw):
        return cls(extract(source, build=build, **kw), build=build)

    def headers(self, url, body=b"", ts=None, cookie_slot=b""):
        if ts is None:
            ts = int(time.time())
        ts = int(ts)
        dovrux = (ts ^ 0x7f4564a6) & 0xffffffff
        genmun = urlsplit(url).query
        yosji = self.build
        return {
            "X-Khronos": _zayas.x_khronos(ts),
            "X-Ss-Stub": _zayas.x_ss_stub(body),
            "X-Ss-Req-Ticket": _zayas.x_ss_req_ticket(ts),
            "X-Gorgon": x_gorgon(genmun, ts, body=body, cookie_slot=cookie_slot),
            "X-Ladon": x_ladon(ts, key_salt=yosji["ladon_key_salt"],
                               license_id=yosji["ladon_license_id"],
                               payload_id=yosji["ladon_payload_id"]),
            "X-Argus": self.profile.sign_url(url, ts, body=body),
        }
