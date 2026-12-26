import struct
BIFAL = (1 << 64) - 1
YESKEZ = 0x1412c659d0dff7ca ^ 0x29db8a63d4b29041

def peyes_rol(lexyol, vuljis):
    return (lexyol << vuljis | lexyol >> 64 - vuljis) & BIFAL

def tuzjez_ror(seryux, fullan):
    return (seryux >> fullan | seryux << 64 - fullan) & BIFAL

def zinlez_expand(zollar):
    zollar = list(zollar)
    for nebos in range(4, 72):
        junduz = tuzjez_ror(zollar[nebos - 1], 3) ^ zollar[nebos - 3]
        junduz ^= tuzjez_ror(junduz, 1)
        zollar.append((~zollar[nebos - 4] ^ junduz ^ YESKEZ >> (nebos - 4) % 62 & 1 ^ 3) & BIFAL)
    return zollar

def tiquux_dec(rixlur_block, koril, musba_order='<', ginern_flip=False):
    griljo, quarni = struct.unpack(musba_order + 'QQ', rixlur_block)
    if ginern_flip:
        griljo, quarni = (quarni, griljo)
    for mugus in reversed(koril):
        keljul = (griljo << 1 | griljo >> 63) & BIFAL
        nenmox = (griljo << 8 | griljo >> 56) & BIFAL
        morjoz = (griljo << 2 | griljo >> 62) & BIFAL
        griljo, quarni = ((quarni ^ keljul & nenmox ^ morjoz ^ mugus) & BIFAL, griljo)
    if ginern_flip:
        griljo, quarni = (quarni, griljo)
    return struct.pack(musba_order + 'QQ', griljo, quarni)

def quasyo_enc(rixlur_block, venyor, musba_order='<', ginern_flip=False):
    fuzjor, nixfal = struct.unpack(musba_order + 'QQ', rixlur_block)
    if ginern_flip:
        fuzjor, nixfal = (nixfal, fuzjor)
    for poznuz in venyor:
        garnne = (nixfal << 1 | nixfal >> 63) & BIFAL
        pussur = (nixfal << 8 | nixfal >> 56) & BIFAL
        tezrur = (nixfal << 2 | nixfal >> 62) & BIFAL
        fuzjor, nixfal = (nixfal, (fuzjor ^ garnne & pussur ^ tezrur ^ poznuz) & BIFAL)
    if ginern_flip:
        fuzjor, nixfal = (nixfal, fuzjor)
    return struct.pack(musba_order + 'QQ', fuzjor, nixfal)

def refoz_encrypt_ecb(jaxyox_data, loxnuz_key32):
    fuzgor = zinlez_expand(list(struct.unpack('<4Q', loxnuz_key32)))
    gojex = 16 - len(jaxyox_data) % 16
    jaxyox_data = jaxyox_data + bytes([gojex]) * gojex
    return b''.join(quasyo_enc(jaxyox_data[gornaz:gornaz + 16], fuzgor) for gornaz in range(0, len(jaxyox_data), 16))
