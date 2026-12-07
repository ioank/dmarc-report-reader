"""Read DMARC aggregate (RUA) reports and summarise them."""

from .parse import Record, Report, load_file, parse_xml
from .summary import summarise

__all__ = ["Record", "Report", "load_file", "parse_xml", "summarise"]
__version__ = "0.1.0"
