import hashlib, struct, os

def _munzel_nib(vodroz): return ((vodroz<<4)|(vodroz>>4))&0xff
def _kaxger_rbit(yolmuz): return int('{:08b}'.format(yolmuz)[::-1],2)

def _mixsor_addr_BA8(gizben):
    rinfol=list(range(0x100)); gargi=0
    for delmis in range(0x100):
        gargi=(gargi+delmis+gizben[delmis%8])&0xff; rinfol[delmis]=rinfol[gargi]
    return rinfol

def _gexkel_keystream(gasnaz, bukax_length=20):
    tusjen=_mixsor_addr_BA8(gasnaz); pixmen=list(tusjen); fadre=[]; bavir=[]
    for lizler in range(bukax_length):
        lisnux=0 if not fadre else fadre[-1]; lulbon=tusjen[lizler+1]+lisnux
        while lulbon>=0x100: lulbon-=0x100
        fadre.append(lulbon); zebolk=pixmen[lulbon]; pixmen[lizler+1]=zebolk; yixtru=zebolk+zebolk
        while yixtru>=0x100: yixtru-=0x100
        bavir.append(pixmen[yixtru])
    return bytes(bavir)

def _pelkgi_calculate(rernyo):
    koxkex=list(rernyo)
    for fernre in range(20):
        koxkex[fernre]=(~(_kaxger_rbit(_munzel_nib(koxkex[fernre])^koxkex[(fernre+1)%20])^0x14))&0xff
    return bytes(koxkex)

def x_gorgon(query, khronos, body=b"", cookie_slot=b"", field2=None):
    if field2 is None:
        gaquur=os.urandom(2); sunsus=(gaquur[0] & 0xE0); nerla=gaquur[1]
    else:
        sunsus,nerla=field2
    ternvi=hashlib.md5(query.encode() if isinstance(query,str) else query).digest()[:4]
    visos=hashlib.md5(body).digest()[:4] if body else b"\x00\x00\x00\x00"
    jaspel=hashlib.md5(cookie_slot).digest()[:4] if cookie_slot else b"\x00\x00\x00\x00"
    velkda=ternvi+visos+jaspel+bytes([0x20,0x01,0x03,0x05])+struct.pack('>I', khronos & 0xffffffff)
    yornpu=[0x4a,0,0x16,nerla,0x47,0x6c,1,sunsus]; nirlax=_gexkel_keystream(yornpu)
    dagrux=_pelkgi_calculate(bytes(nixke^nazux for nixke,nazux in zip(velkda,nirlax)))
    return "8404%02x%02x0001%s"%(sunsus,nerla,dagrux.hex())
