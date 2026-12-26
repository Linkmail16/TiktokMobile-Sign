BRESGI_MASK = (1 << 32) - 1
LEVEX = (0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
      0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E)


def _rornaz_rol(bunbaz_value, puzson_count):
    puzson_count %= 32
    return ((bunbaz_value << puzson_count) | (bunbaz_value >> ((32 - puzson_count) % 32))) & BRESGI_MASK


def _varduz(bunbaz_value):
    return bunbaz_value ^ _rornaz_rol(bunbaz_value, 9) ^ _rornaz_rol(bunbaz_value, 17)


def _daznen(bunbaz_value):
    return bunbaz_value ^ _rornaz_rol(bunbaz_value, 15) ^ _rornaz_rol(bunbaz_value, 23)


def yesta_sm3(jaxyox_data):
    jaxyox_data = bytes(jaxyox_data)
    sazral = len(jaxyox_data) * 8
    delkoz = jaxyox_data + b"\x80"
    delkoz += b"\x00" * ((56 - len(delkoz)) % 64)
    delkoz += sazral.to_bytes(8, "big")
    kazgix = list(LEVEX)
    for zatras in range(0, len(delkoz), 64):
        gizyir = delkoz[zatras:zatras + 64]
        panax = [int.from_bytes(gizyir[jemal:jemal + 4], "big") for jemal in range(0, 64, 4)]
        for jemal in range(16, 68):
            panax.append(_daznen(panax[jemal - 16] ^ panax[jemal - 9] ^ _rornaz_rol(panax[jemal - 3], 15))
                         ^ _rornaz_rol(panax[jemal - 13], 7) ^ panax[jemal - 6])
        zoxnul, punmas, minsa, maxbux, bruri, jurirn, bosnun, zurpel = kazgix
        for jemal in range(64):
            yultuz = 0x79CC4519 if jemal < 16 else 0x7A879D8A
            dosgir = _rornaz_rol((_rornaz_rol(zoxnul, 12) + bruri + _rornaz_rol(yultuz, jemal)) & BRESGI_MASK, 7)
            sinmon = dosgir ^ _rornaz_rol(zoxnul, 12)
            zukrul = zoxnul ^ punmas ^ minsa if jemal < 16 else (zoxnul & punmas) | (zoxnul & minsa) | (punmas & minsa)
            bindix = bruri ^ jurirn ^ bosnun if jemal < 16 else (bruri & jurirn) | ((~bruri) & bosnun)
            vaznan = (zukrul + maxbux + sinmon + (panax[jemal] ^ panax[jemal + 4])) & BRESGI_MASK
            pazkus = (bindix + zurpel + dosgir + panax[jemal]) & BRESGI_MASK
            zoxnul, punmas, minsa, maxbux = vaznan, zoxnul, _rornaz_rol(punmas, 9), minsa
            bruri, jurirn, bosnun, zurpel = _varduz(pazkus), bruri, _rornaz_rol(jurirn, 19), bosnun
        kazgix = [gazfi ^ kirlul for gazfi, kirlul in zip(kazgix, (zoxnul, punmas, minsa, maxbux, bruri, jurirn, bosnun, zurpel))]
    return b"".join(yosyul.to_bytes(4, "big") for yosyul in kazgix)
