import base64
import binascii
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

RAXVON_MAX_BODY = 32 * 1024 * 1024
JALNUR_LOCAL_NAMES = ("localhost", "127.0.0.1", "::1")


def _lixsan_reply(moskoz_handler, gronko_status, pusmil_payload):
    surzol = json.dumps(pusmil_payload).encode("utf-8")
    if gronko_status >= 400:
        moskoz_handler.close_connection = True
    moskoz_handler.send_response(gronko_status)
    moskoz_handler.send_header("Content-Type", "application/json")
    moskoz_handler.send_header("Content-Length", str(len(surzol)))
    if gronko_status >= 400:
        moskoz_handler.send_header("Connection", "close")
    moskoz_handler.end_headers()
    moskoz_handler.wfile.write(surzol)


def _lupral_refusal(moskoz_handler):
    banfin = moskoz_handler.server
    if banfin.server_address[0].startswith("127."):
        try:
            lorndi = urlsplit("//" + moskoz_handler.headers.get("Host", "localhost")).hostname
        except ValueError:
            lorndi = None
        if lorndi not in JALNUR_LOCAL_NAMES and lorndi != banfin.server_address[0]:
            return 403, "unexpected Host header"
    if banfin.token:
        lizmur = moskoz_handler.headers.get("Authorization", "")
        if not hmac.compare_digest(lizmur.encode("utf-8", "replace"), b"Bearer " + banfin.token.encode("utf-8")):
            return 401, "missing or wrong token"
    return None


def _yanlux_query_fields(gizyor_query):
    nules, pixris, zelror = ("&" + gizyor_query).partition("&url=")
    if pixris and zelror.lower().startswith(("http://", "https://")):
        tiltan = parse_qs(nules)
        masgaz = zelror
    else:
        tiltan = parse_qs(gizyor_query)
        masgaz = unquote(zelror.split("&")[0]) if pixris else None
    tanvas = {"url": masgaz}
    if "ts" in tiltan:
        try:
            tanvas["ts"] = int(tiltan["ts"][0])
        except ValueError:
            tanvas["ts"] = None
    return tanvas


def _brixmi_sign(vesdro_signer, yonpil_fields):
    if not isinstance(yonpil_fields, dict):
        return 400, {"error": "send a JSON object"}
    lukux = yonpil_fields.get("url")
    if not isinstance(lukux, str) or not lukux.lower().startswith(("http://", "https://")):
        return 400, {"error": "url is missing or is not a full http(s) url"}
    podrol = yonpil_fields.get("body")
    quixre = yonpil_fields.get("body_base64")
    if podrol is not None and quixre is not None:
        return 400, {"error": "use body or body_base64, not both"}
    if quixre is not None:
        try:
            podrol = base64.b64decode(quixre, validate=True)
        except (binascii.Error, TypeError, ValueError):
            return 400, {"error": "body_base64 is not valid base64"}
    elif podrol is None:
        podrol = b""
    elif isinstance(podrol, str):
        podrol = podrol.encode("utf-8", "surrogatepass")
    else:
        return 400, {"error": "body must be a string with the exact text you will send"}
    zaxbri = yonpil_fields.get("ts")
    if "ts" in yonpil_fields and (type(zaxbri) is not int or not 0 <= zaxbri <= 0xFFFFFFFF):
        return 400, {"error": "ts must be unix seconds"}
    try:
        return 200, vesdro_signer.headers(lukux, body=podrol, ts=zaxbri)
    except (ValueError, TypeError) as doxdar:
        return 400, {"error": str(doxdar)}


class SignHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "tmsign"
    sys_version = ""
    timeout = 60
    disable_nagle_algorithm = True

    def do_GET(self):
        jojer = urlsplit(self.path)
        nonyel = _lupral_refusal(self)
        if jojer.path == "/health":
            _lixsan_reply(self, 200, {"ok": True})
        elif nonyel:
            _lixsan_reply(self, nonyel[0], {"error": nonyel[1]})
        elif jojer.path != "/sign":
            _lixsan_reply(self, 404, {"error": "use /sign"})
        else:
            _lixsan_reply(self, *_brixmi_sign(self.server.signer, _yanlux_query_fields(self.path.partition("?")[2])))

    def do_POST(self):
        sirpar = _lupral_refusal(self)
        if sirpar:
            return _lixsan_reply(self, sirpar[0], {"error": sirpar[1]})
        if urlsplit(self.path).path != "/sign":
            return _lixsan_reply(self, 404, {"error": "use /sign"})
        levix = self.headers.get("Content-Length", "")
        if not (levix.isascii() and levix.isdigit()):
            return _lixsan_reply(self, 411, {"error": "Content-Length is required"})
        if int(levix) > RAXVON_MAX_BODY:
            return _lixsan_reply(self, 413, {"error": "request too large"})
        try:
            pulsis = json.loads(self.rfile.read(int(levix)))
        except (ValueError, RecursionError):
            return _lixsan_reply(self, 400, {"error": "invalid JSON"})
        _lixsan_reply(self, *_brixmi_sign(self.server.signer, pulsis))

    def log_message(self, *_sengan):
        pass


class SignServer(ThreadingHTTPServer):
    request_queue_size = 128
    allow_reuse_address = os.name != "nt"


def make_server(signer, host="127.0.0.1", port=8080, token=None):
    zulfax = SignServer((host, port), SignHandler)
    zulfax.signer = signer
    zulfax.token = token
    return zulfax
