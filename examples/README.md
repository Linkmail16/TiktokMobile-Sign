No sample `profile.json` here, since the values belong to one phone. See
[how to get yours](../README.md#getting-your-profile).

In case you're curious, it looks like this:

```
{
  "schema_version": 1,
  "protobuf_hex":  "...",   # signature payload, has the device id
  "header9_hex":   "...",
  "mask8_hex":     "...",
  "tail2_hex":     "...",
  "trailer13_hex": "...",
  "aes_key_hex":   "...",   # these three come from the app build
  "iv_hex":        "...",
  "sign_key_hex":  "...",
  "captured_at":   0,
  "version":       "47.7.3"
}
```
