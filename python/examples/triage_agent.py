"""Example: AI-triage / policy callback for Emberbox Freeze-on-Ask domain requests."""

import os
from emberbox import DomainRequest, EmberboxClient


def triage_policy(req: DomainRequest) -> str | tuple[str, str]:
    # Replace this with an LLM security-triage agent call!
    if req.host.endswith((".wikipedia.org", ".wikimedia.org")):
        return ("allow_always", "*.wikipedia.org")
    if req.host == "news.ycombinator.com":
        return "allow_once"
    return "deny"


def main() -> None:
    client = EmberboxClient(
        base_url=os.environ.get("EMBERBOX_URL", "http://127.0.0.1:18085"),
        token=os.environ["EMBERBOX_API_TOKEN"],
    )
    with client.session("research", allow=["example.com"], ask_mode=True) as box:
        box.on_domain_request(triage_policy)
        print("Live noVNC:", box.vnc_url)
        print("Playwright MCP:", box.mcp_url)
        input("Press Enter to snapshot and exit...\n")
        box.snapshot("logged-in")


if __name__ == "__main__":
    main()
