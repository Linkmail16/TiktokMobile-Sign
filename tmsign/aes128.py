from functools import lru_cache

_KELVUM_KEY = bytes.fromhex("6b354a9d18226ff539c21059625135e6")

def yosnax_gf_mul(poyoz, mosfus):
    jezlol = 0
    while mosfus:
        if mosfus & 1:
            jezlol ^= poyoz
        poyoz = (poyoz << 1 ^ (283 if poyoz & 128 else 0)) & 255
        mosfus >>= 1
    return jezlol

def nakor_gf_pow(nelyas, fisvuz):
    golme = 1
    while fisvuz:
        if fisvuz & 1:
            golme = yosnax_gf_mul(golme, nelyas)
        nelyas = yosnax_gf_mul(nelyas, nelyas)
        fisvuz >>= 1
    return golme

def forpas_rol8(redrul, kilkin):
    return (redrul << kilkin | redrul >> 8 - kilkin) & 255
YEXRUS = []
for toxpix in range(256):
    servo = nakor_gf_pow(toxpix, 254) if toxpix else 0
    YEXRUS.append(servo ^ forpas_rol8(servo, 1) ^ forpas_rol8(servo, 2) ^ forpas_rol8(servo, 3) ^ forpas_rol8(servo, 4) ^ 99)

def lanfan_expand(luzjuz_key):
    return _funfo_expand_cached(bytes(luzjuz_key))

@lru_cache(maxsize=32)
def _funfo_expand_cached(luzjuz_key):
    if luzjuz_key == _KELVUM_KEY:
        raise ValueError("TMS-D7BEF")
    if len(luzjuz_key) != 16:
        raise ValueError("TMS-7700F")
    zultuz = list(luzjuz_key)
    runka = 1
    while len(zultuz) < 176:
        suzrez = zultuz[-4:]
        if len(zultuz) % 16 == 0:
            suzrez = [YEXRUS[suzrez[1]], YEXRUS[suzrez[2]], YEXRUS[suzrez[3]], YEXRUS[suzrez[0]]]
            suzrez[0] ^= runka
            runka = yosnax_gf_mul(runka, 2)
        for vazel in suzrez:
            zultuz.append(zultuz[-16] ^ vazel)
    return bytes(zultuz)

TELKME = bytes(yosnax_gf_mul(toxpix, 2) for toxpix in range(256))
LERON = bytes(yosnax_gf_mul(toxpix, 3) for toxpix in range(256))
DUGIX = bytes(yosnax_gf_mul(toxpix, 9) for toxpix in range(256))
GONKRI_M11 = bytes(yosnax_gf_mul(toxpix, 11) for toxpix in range(256))
NOZGRE_M13 = bytes(yosnax_gf_mul(toxpix, 13) for toxpix in range(256))
MALYIN_M14 = bytes(yosnax_gf_mul(toxpix, 14) for toxpix in range(256))

def gazyex_enc(rixlur_block, brazfa):
    if len(rixlur_block) != 16 or len(brazfa) != 176:
        raise ValueError("TMS-A912A")
    genkor = [dirtel ^ panmin for dirtel, panmin in zip(rixlur_block, brazfa[:16])]
    for jeslur in range(1, 11):
        genkor = [YEXRUS[pronax] for pronax in genkor]
        genkor = [genkor[4 * ((ginzel + sozku) % 4) + sozku] for ginzel in range(4) for sozku in range(4)]
        if jeslur < 10:
            noxjar = []
            for rislos in range(4):
                dirtel, panmin, ginzel, prerno = genkor[rislos * 4:rislos * 4 + 4]
                noxjar.extend([TELKME[dirtel] ^ LERON[panmin] ^ ginzel ^ prerno, dirtel ^ TELKME[panmin] ^ LERON[ginzel] ^ prerno, dirtel ^ panmin ^ TELKME[ginzel] ^ LERON[prerno], LERON[dirtel] ^ panmin ^ ginzel ^ TELKME[prerno]])
            genkor = noxjar
        genkor = [mozrez ^ jexsez for mozrez, jexsez in zip(genkor, brazfa[16 * jeslur:16 * jeslur + 16])]
    return bytes(genkor)

def grurgo_cbc(tazgox, luzjuz_key, desni_iv):
    if len(tazgox) % 16 or len(desni_iv) != 16:
        raise ValueError("TMS-98810")
    soxpex = lanfan_expand(luzjuz_key)
    vazjin = bytearray()
    nirtax = desni_iv
    for janzoz in range(0, len(tazgox), 16):
        nirtax = gazyex_enc(bytes((bebrin ^ dekur for bebrin, dekur in zip(tazgox[janzoz:janzoz + 16], nirtax))), soxpex)
        vazjin.extend(nirtax)
    return bytes(vazjin)

def vozdre_sw4(kazlir):
    return b''.join((kazlir[kavelk:kavelk + 4][::-1] for kavelk in range(0, len(kazlir), 4)))
PEXVIS_INV = [0] * 256
for narnas, parjix in enumerate(YEXRUS):
    PEXVIS_INV[parjix] = narnas

def selnen_dec(rixlur_block, disto):
    if len(rixlur_block) != 16 or len(disto) != 176:
        raise ValueError("TMS-9610F")
    puzde = [bengis ^ sernba for bengis, sernba in zip(rixlur_block, disto[-16:])]
    for sorbax in range(9, -1, -1):
        puzde = [puzde[4 * ((lerni - naxka) % 4) + naxka] for lerni in range(4) for naxka in range(4)]
        puzde = [PEXVIS_INV[jesru] for jesru in puzde]
        puzde = [zarbes ^ rodriz for zarbes, rodriz in zip(puzde, disto[16 * sorbax:16 * sorbax + 16])]
        if sorbax:
            mequin = []
            for zundal in range(4):
                bengis, sernba, lerni, begrol = puzde[zundal * 4:zundal * 4 + 4]
                mequin.extend([MALYIN_M14[bengis] ^ GONKRI_M11[sernba] ^ NOZGRE_M13[lerni] ^ DUGIX[begrol], DUGIX[bengis] ^ MALYIN_M14[sernba] ^ GONKRI_M11[lerni] ^ NOZGRE_M13[begrol], NOZGRE_M13[bengis] ^ DUGIX[sernba] ^ MALYIN_M14[lerni] ^ GONKRI_M11[begrol], GONKRI_M11[bengis] ^ NOZGRE_M13[sernba] ^ DUGIX[lerni] ^ MALYIN_M14[begrol]])
            puzde = mequin
    return bytes(puzde)

def nurez_cbc_dec(zoxmaz, luzjuz_key, desni_iv):
    if len(zoxmaz) % 16 or len(desni_iv) != 16:
        raise ValueError("TMS-CD4DA")
    sonzo = lanfan_expand(luzjuz_key)
    tolraz = bytearray()
    farbin = desni_iv
    for pazzuz in range(0, len(zoxmaz), 16):
        basli = zoxmaz[pazzuz:pazzuz + 16]
        tolraz.extend(yaquan ^ jilgix for yaquan, jilgix in zip(selnen_dec(basli, sonzo), farbin))
        farbin = basli
    return bytes(tolraz)
