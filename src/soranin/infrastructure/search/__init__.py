"""Search backend adapters for OSINT dorking without hard SerpApi dependency."""

from soranin.infrastructure.search.cascade import CascadeSearchBackend
from soranin.infrastructure.search.ddgs_backend import DdgsSearchBackend
from soranin.infrastructure.search.searxng import SearXNGSearchBackend
from soranin.infrastructure.search.serpapi import SerpApiSearchBackend
from soranin.infrastructure.search.serper import SerperSearchBackend

__all__ = [
    "CascadeSearchBackend",
    "DdgsSearchBackend",
    "SearXNGSearchBackend",
    "SerpApiSearchBackend",
    "SerperSearchBackend",
]
