"""The explicit list of connectors the application offers.

This is the only place connectors are chosen. Real connectors (B6, B7) are added here.
"""

from typing import Literal

from sentinel.connectors.catalogue import ToolCatalogue
from sentinel.connectors.fake import FakeConnector, demo_store


def build_catalogue(environment: Literal["development", "production"]) -> ToolCatalogue:
    if environment == "development":
        return ToolCatalogue([FakeConnector(demo_store())])
    # The fake connector is never offered in production.
    return ToolCatalogue([])
