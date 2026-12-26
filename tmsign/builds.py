BUILDS = {
    "android-1233": {
        "aid": "1233",
        "aes_key_hex": "8252970d959b06db102e17d85c0ec1af",
        "iv_hex":      "4d207ea37a419f7d622f81c6a2f53594",
        "sign_key_hex":"c02f250f86cc4f198d5706398d292a8b74169aba61affe7cba02e4a3b5198163",
        "ladon_license_id": 1611921764,
        "ladon_payload_id": "3019",
        "ladon_key_salt": "1233",
        "argus_version": "47.7.3",
    },
}

DEFAULT_BUILD = "android-1233"


def get_build(name=None):
    name = name or DEFAULT_BUILD
    try:
        return BUILDS[name]
    except KeyError:
        raise KeyError("unknown build %r; known: %s" % (name, ", ".join(sorted(BUILDS))))
