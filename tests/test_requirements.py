from securecodeai.requirements import find_manifests, parse_manifest


def test_parse_manifest(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text(
        "# comment line\n"
        "Flask==2.0.1  # inline comment\n"
        "\n"
        "requests>=2.0\n"
        "-r other.txt\n"
        "--index-url https://example.com/simple\n"
        "git+https://github.com/org/repo.git#egg=repo\n"
        "PyYAML==6.0 \\\n"
        "    --hash=sha256:abc\n"
        "django[argon2]==4.2 ; python_version >= '3.8'\n"
        "not a valid line ===\n"
    )
    packages, warnings = parse_manifest(manifest, tmp_path)
    by_name = {p.normalized: p for p in packages}

    assert set(by_name) == {"flask", "requests", "pyyaml", "django"}
    assert by_name["flask"].pinned_version == "2.0.1"
    assert by_name["flask"].line == 2
    assert by_name["requests"].pinned_version is None
    assert by_name["pyyaml"].pinned_version == "6.0"
    assert by_name["pyyaml"].line == 8
    assert by_name["django"].pinned_version == "4.2"
    assert len(warnings) == 1


def test_find_manifests_skips_virtualenvs(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask\n")
    (tmp_path / "requirements-dev.txt").write_text("pytest\n")
    venv = tmp_path / ".venv" / "lib"
    venv.mkdir(parents=True)
    (venv / "requirements.txt").write_text("ignored\n")
    names = sorted(p.name for p in find_manifests(tmp_path))
    assert names == ["requirements-dev.txt", "requirements.txt"]
