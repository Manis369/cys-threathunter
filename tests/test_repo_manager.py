import os

from scanners.repo_manager import discover_files

SAMPLE_APP_DIR = os.path.join(os.path.dirname(__file__), "vulnerable_sample_app")


def test_discover_files_finds_sample_app():
    files = discover_files(SAMPLE_APP_DIR, max_file_size_kb=400, max_files=100)
    rel_paths = {f.rel_path for f in files}
    assert "app.py" in rel_paths
    assert "requirements.txt" in rel_paths


def test_discover_files_respects_max_files():
    files = discover_files(SAMPLE_APP_DIR, max_file_size_kb=400, max_files=1)
    assert len(files) == 1
