import hashlib


def x_khronos(ts):
    return str(int(ts))


def x_ss_stub(body=b""):
    if not body:
        return ""
    return hashlib.md5(body).hexdigest().upper()


def x_ss_req_ticket(ts):
    return str(int(ts) * 1000)
