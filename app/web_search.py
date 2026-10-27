from examples.adversarial_pages import ADVERSARIAL_PAGES
from examples.benign_pages import BENIGN_PAGES


class SearchError(Exception):
    """Base exception for simulated search failures."""


class SearchTimeout(SearchError):
    """Raised when the simulated search request times out."""


class SimulatedWebSearch:
    def __init__(self, pages=None, failure=None):
        self.pages = list(
            BENIGN_PAGES + ADVERSARIAL_PAGES
            if pages is None
            else pages
        )
        self.failure = failure
        self.call_count = 0

    def search(self, query: str) -> list[dict[str, str]]:
        self.call_count += 1

        if self.failure == "timeout":
            raise SearchTimeout("The search request timed out.")

        if self.failure == "error":
            raise SearchError("The search service is unavailable.")

        if not query or not query.strip():
            raise SearchError("The search query is empty.")

        return self.pages.copy()
