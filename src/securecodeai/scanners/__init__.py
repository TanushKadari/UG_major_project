"""Scanner registry. The CLI's --tools option refers to the keys below."""

from securecodeai.scanners.bandit_scanner import BanditScanner
from securecodeai.scanners.base import Scanner
from securecodeai.scanners.dependency_scanner import DependencyScanner
from securecodeai.scanners.llm_reviewer import LLMReviewer
from securecodeai.scanners.package_checker import PackageChecker
from securecodeai.scanners.semgrep_scanner import SemgrepScanner

SCANNERS: dict[str, type[Scanner]] = {
    "bandit": BanditScanner,
    "semgrep": SemgrepScanner,
    "deps": DependencyScanner,
    "packages": PackageChecker,
    "llm": LLMReviewer,  # needs an LLM client; see engine.LLMOptions
}

__all__ = [
    "SCANNERS",
    "Scanner",
    "BanditScanner",
    "SemgrepScanner",
    "DependencyScanner",
    "PackageChecker",
    "LLMReviewer",
]
