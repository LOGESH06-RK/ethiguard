from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

EXTENSION_LANGUAGES: Dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".jsx": "React/JSX",
    ".tsx": "React/TSX",
    ".php": "PHP",
    ".java": "Java",
    ".kt": "Kotlin",
    ".go": "Go",
    ".rb": "Ruby",
    ".cs": "C#",
    ".dart": "Dart",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".sql": "SQL",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".json": "JSON",
    ".xml": "XML",
    ".sh": "Shell",
    ".env": "Environment Config",
}

MANIFEST_NAMES = {
    "requirements.txt",
    "package.json",
    "pubspec.yaml",
    "pom.xml",
    "composer.json",
    "gemfile",
    "go.mod",
}

SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build", ".dart_tool"}


def inspect_project_structure(root_dir: Path) -> Dict[str, Any]:
    lang_counts: Counter[str] = Counter()
    manifests: List[str] = []
    source_files: List[str] = []
    frameworks: set[str] = set()
    total_lines = 0
    total_files = 0

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            full = Path(dirpath) / fname
            rel = str(full.relative_to(root_dir)).replace("\\", "/")
            total_files += 1
            lower = fname.lower()

            if lower in MANIFEST_NAMES:
                manifests.append(rel)

            ext = full.suffix.lower()
            if lower == ".env" or lower.startswith(".env."):
                lang_counts["Environment Config"] += 1
                source_files.append(rel)
            elif ext in EXTENSION_LANGUAGES:
                lang_counts[EXTENSION_LANGUAGES[ext]] += 1
                source_files.append(rel)

            if full.stat().st_size <= 512 * 1024 and (ext in EXTENSION_LANGUAGES or lower in MANIFEST_NAMES):
                try:
                    content = full.read_text(encoding="utf-8", errors="ignore")
                    total_lines += content.count("\n") + 1
                    lc = content.lower()
                    if "fastapi" in lc:
                        frameworks.add("FastAPI")
                    if "flask" in lc:
                        frameworks.add("Flask")
                    if "django" in lc:
                        frameworks.add("Django")
                    if "express(" in lc or '"express"' in lc:
                        frameworks.add("Express.js")
                    if '"react"' in lc or "from 'react'" in lc:
                        frameworks.add("React")
                    if '"next"' in lc:
                        frameworks.add("Next.js")
                    if '"vue"' in lc:
                        frameworks.add("Vue.js")
                    if "flutter:" in lc and lower == "pubspec.yaml":
                        frameworks.add("Flutter")
                    if "org.springframework" in lc:
                        frameworks.add("Spring Boot")
                    if "laravel" in lc:
                        frameworks.add("Laravel")
                except OSError:
                    pass

    return {
        "total_files": total_files,
        "analyzed_candidate_files": len(source_files),
        "total_lines": total_lines,
        "languages": dict(lang_counts.most_common()),
        "frameworks": sorted(frameworks),
        "manifests": manifests,
        "sample_files": source_files[:60],
    }
