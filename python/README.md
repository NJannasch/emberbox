# emberbox (Python SDK)

Zero-dependency Python client for [Emberbox](../README.md) Firecracker browser microVMs.

```bash
pip install -e .
```

```python
from emberbox import EmberboxClient

client = EmberboxClient("http://127.0.0.1:18085", token="...")
with client.session("research", allow=["*.wikipedia.org"], ask_mode=True) as box:
    box.on_domain_request(lambda req: "allow_once" if "wikimedia" in req.host else "deny")
    print(box.vnc_url, box.mcp_url)
```
