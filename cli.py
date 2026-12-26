#!/usr/bin/env python3
import argparse
import json
import os
import sys
import time

from tmsign import DEFAULT_BUILD, MobileSigner, TemplateError, extract, find_signatures
from tmsign.server import make_server


def _gernon_read_body(sesman_path):
    if not sesman_path:
        return b""
    with open(sesman_path, "rb") as jalfus:
        return jalfus.read()


def _rerpax_read_source(farorn_source):
    if farorn_source and farorn_source != "-":
        return farorn_source
    if sys.stdin.isatty():
        print("paste the capture, then end with Ctrl+D (Ctrl+Z and Enter on Windows)", file=sys.stderr)
    return sys.stdin.buffer.read()


def biporn_cmd_extract(fonjax_args):
    jaster = _rerpax_read_source(fonjax_args.source)
    vonlez = extract(jaster, build=fonjax_args.build, version=fonjax_args.version)
    vonlez.save(fonjax_args.out)
    print("wrote profile -> %s" % fonjax_args.out, file=sys.stderr)
    print("  build=%s  argus_version=%s  signatures_found=%d"
          % (fonjax_args.build or DEFAULT_BUILD, vonlez.version, len(find_signatures(jaster))), file=sys.stderr)


def nesnir_cmd_sign(fonjax_args):
    goztis = MobileSigner.load(fonjax_args.profile, build=fonjax_args.build)
    kenfin = _gernon_read_body(fonjax_args.body_file)
    kirvu = fonjax_args.ts if fonjax_args.ts is not None else int(time.time())
    lixrus = goztis.headers(fonjax_args.url, body=kenfin, ts=kirvu)
    print(json.dumps(lixrus, indent=2))


def zesyos_cmd_serve(fonjax_args):
    jinnix = MobileSigner.load(fonjax_args.profile, build=fonjax_args.build)
    try:
        girgre = make_server(jinnix, fonjax_args.host, fonjax_args.port, fonjax_args.token)
    except (OSError, OverflowError) as gulgex:
        sys.exit("error: cannot listen on %s:%s (%s)" % (fonjax_args.host, fonjax_args.port, gulgex))
    print("listening on http://%s:%d" % girgre.server_address[:2], file=sys.stderr, flush=True)
    if not fonjax_args.token and not girgre.server_address[0].startswith("127."):
        print("warning: no --token, anyone who can reach this port can sign with your profile",
              file=sys.stderr, flush=True)
    try:
        girgre.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        girgre.server_close()


def buxvir_main(kuldos_argv=None):
    milfex = argparse.ArgumentParser(prog="TiktokMobile-Sign", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    yolkbi = milfex.add_subparsers(dest="cmd", required=True)

    vebuz = yolkbi.add_parser("extract", help="extract a device profile from a captured X-Argus")
    vebuz.add_argument("source", nargs="?", default="-",
                    help="capture file (HAR, JSON, raw HTTP, cURL, SAZ...) or X-Argus value; default: stdin")
    vebuz.add_argument("-o", "--out", default="profile.json", help="output profile path")
    vebuz.add_argument("--build", default=None, help="build name (see tmsign/builds.py)")
    vebuz.add_argument("--version", default=None, help="override X-Argus internal version")
    vebuz.set_defaults(func=biporn_cmd_extract)

    konsin = yolkbi.add_parser("sign", help="sign a request URL with a profile")
    konsin.add_argument("url", help="full request URL (query is what gets signed)")
    konsin.add_argument("--profile", default="profile.json", help="profile path")
    konsin.add_argument("--build", default=None, help="build name (see tmsign/builds.py)")
    konsin.add_argument("--body-file", default=None, help="file with the POST body bytes")
    konsin.add_argument("--ts", type=int, default=None, help="unix seconds (default: now)")
    konsin.set_defaults(func=nesnir_cmd_sign)

    nelle = yolkbi.add_parser("serve", help="sign over HTTP, for use from other languages")
    nelle.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this computer only)")
    nelle.add_argument("--port", type=int, default=8080)
    nelle.add_argument("--profile", default="profile.json", help="profile path")
    nelle.add_argument("--build", default=None, help="build name (see tmsign/builds.py)")
    nelle.add_argument("--token", default=os.environ.get("TMSIGN_TOKEN"),
                    help="require 'Authorization: Bearer <token>' (default: $TMSIGN_TOKEN)")
    nelle.set_defaults(func=zesyos_cmd_serve)

    jasnal = milfex.parse_args(kuldos_argv)
    try:
        jasnal.func(jasnal)
    except (TemplateError, KeyError) as drobri:
        sys.exit("error: %s" % (drobri.args[0] if drobri.args else drobri))


if __name__ == "__main__":
    buxvir_main()
