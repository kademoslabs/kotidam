"""Build hook: give the package index a README whose links and pictures work there.

On GitHub the README points at files beside it (``docs/faq.md``, ``assets/...``). On the
Python Package Index those addresses lead nowhere, so each is rewritten to the same file
at this version's tag in the repository.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from hatchling.metadata.plugin.interface import MetadataHookInterface

REPOSITORY = "https://github.com/kademoslabs/kotidam"
RAW = "https://raw.githubusercontent.com/kademoslabs/kotidam"
_ELSEWHERE = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|#|//)", re.IGNORECASE)


def absolute_links(text: str, version: str) -> str:
    """The README with every address that is relative to the repository made absolute."""
    tag = f"v{version}"

    def page(target: str) -> str:
        return target if _ELSEWHERE.match(target) else f"{REPOSITORY}/blob/{tag}/{target}"

    def picture(target: str) -> str:
        return target if _ELSEWHERE.match(target) else f"{RAW}/{tag}/{target}"

    text = re.sub(r"\]\(([^)\s]+)\)", lambda m: f"]({page(m.group(1))})", text)
    text = re.sub(r'href="([^"]+)"', lambda m: f'href="{page(m.group(1))}"', text)
    return re.sub(
        r'(src|srcset)="([^"]+)"', lambda m: f'{m.group(1)}="{picture(m.group(2))}"', text
    )


class ReadmeForTheIndex(MetadataHookInterface):
    PLUGIN_NAME = "custom"

    def update(self, metadata: dict[str, Any]) -> None:
        readme = Path(self.root, "README.md").read_text(encoding="utf-8")
        metadata["readme"] = {
            "content-type": "text/markdown",
            "text": absolute_links(readme, metadata["version"]),
        }
