# TiktokMobile-Sign

Signs TikTok Android app requests in plain Python. You pass it a URL and it
gives you back `X-Argus`, `X-Gorgon`, `X-Ladon`, `X-Khronos`, `X-Ss-Stub` and
`X-Ss-Req-Ticket`.

No emulator, no .so files, nothing to pip install. Python 3.8 or newer.

It's for the current app. I built it against TikTok Android 47.7.3 (app id 1233).

```python
from tmsign import MobileSigner

signer = MobileSigner.load("profile.json")
headers = signer.headers("https://.../?aid=1233&...", body=b"")
```

> [!IMPORTANT]
> There's no `profile.json` in the repo and it won't sign without one. The
> signature has the device's own IDs inside, so for security I can't share mine.
> You have to get yours from your own phone, and the extractor does that from a
> single captured request.
>
> Please don't grab one from someone else. Using your own values is better for
> the account's trust factor, and a recycled profile that lots of people are
> using can get you shadow banned.

## Getting your profile

First you need to capture a request from the app that has the `X-Argus` header.
I'll use [HTTP Toolkit](https://httptoolkit.com) here, but any sniffer will do
(mitmproxy, Charles, Fiddler, Burp, whatever you already have).

1. Connect the phone or emulator with ADB and choose "Android device via ADB".
2. Open TikTok and scroll a bit.
3. Search for `x-argus` and open any of the requests.
4. Copy the header value, or save the whole request.

You'll most likely need root, or an emulator, because TikTok ignores
certificates installed by the user. If you only see TLS errors, or nothing at
all, it's that. And it has to be the app: the website signs things differently.

Then:

```bash
python cli.py extract capture.har
```

and you have your `profile.json`.

It doesn't have to be a HAR. It also reads Fiddler, Charles, Burp and mitmproxy
files, raw HTTP/1.1 or HTTP/2 in a txt, a cURL command (bash or cmd),
PowerShell, `fetch`, Python code, JSON, Postman collections, or just the header
by itself. Zipped is fine too. If there are several signatures in there it uses
the newest one that works.

These work as well:

```bash
python cli.py extract "<X-Argus value>"
python cli.py extract < request.txt
python cli.py extract                     # paste it in the terminal
```

Careful with your captures: they usually have your session cookies in them, so
anyone who gets the file can get into your account. Don't upload them to an
issue, and don't upload your `profile.json` either.

## Signing

```bash
python cli.py sign "https://.../?aid=1233&..." --profile profile.json
```

Add `--body-file body.bin` if it's a POST.

Or from your own code:

```python
from tmsign import MobileSigner, extract

extract("capture.har").save("profile.json")   # just the first time

signer = MobileSigner.load("profile.json")
headers = signer.headers(url, body=b"")
```

Send exactly the same URL and body you signed. If you reorder the params or
touch the body afterwards, the signature is no longer valid. The device params
in the URL and the User-Agent should match the phone you took the profile from.

### A full example

Here's a whole GET from start to finish, pulling a user's profile. I sign the
URL, drop the headers onto the request and send it (I use `requests` here, but
anything works, the library itself needs nothing):

```python
import requests
from tmsign import MobileSigner

signer = MobileSigner.load("profile.json")

url = ("https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/aweme/user/"
       "?aid=1233&sec_user_id=MS4wLjABAAAA...&device_platform=android")

headers = signer.headers(url)
headers["User-Agent"] = "com.zhiliaoapp.musically/..."   # the phone's own UA

r = requests.get(url, headers=headers, cookies={"sessionid": "..."})
print(r.json())
```

A POST is the same, you just pass the body to both, the one you sign and the
one you send:

```python
body = b'{"foo": "bar"}'
headers = signer.headers(url, body=body)
r = requests.post(url, headers=headers, data=body, cookies={"sessionid": "..."})
```

### From other languages

If you don't use Python, start the server and call it from whatever you have:

```bash
python cli.py serve
```

```bash
curl http://127.0.0.1:8080/sign -d '{"url": "https://.../?aid=1233&..."}'
```

It answers with the headers as JSON. In Node, for example:

```js
const res = await fetch("http://127.0.0.1:8080/sign", {
  method: "POST",
  body: JSON.stringify({ url, body }),
});
const headers = await res.json();
```

`body` is the exact text you're going to send. If it's binary use `body_base64`,
and if there isn't one leave it out. You can also send `ts` (unix seconds).
For a quick test, `GET /sign?url=...` works too.

By default only your own computer can reach it. To open it to others use
`--host 0.0.0.0`, and put a `--token` on it, because otherwise anyone who finds
the port can sign with your device. The client then has to send
`Authorization: Bearer <token>`. It's plain HTTP, so if it goes over the
internet put it behind nginx or similar with HTTPS.

### Just one header

If you only need one of them:

```python
from tmsign.gorgon import x_gorgon
from tmsign.ladon import x_ladon
from tmsign.khronos import x_khronos, x_ss_stub, x_ss_req_ticket
```

## If something fails

- `no X-Argus header found in the capture`: wrong path, the value got cut off
  when you copied it, or that request wasn't signed. Try another one.
- `found X-Argus, but none matches the keys of this build`: it probably comes
  from an app build I don't have in [`builds.py`](tmsign/builds.py). Those keys
  are the same for everyone on that build, so if you have the ones for another
  build you can add them there and use `--build`.
- `TMS-` and some letters and numbers: internal error. Open an issue with the
  code and tell me what you were doing (without the capture).

---

Made for research. Not affiliated with TikTok or ByteDance, and what you do with
it is on you.
