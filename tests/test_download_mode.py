"""Download mode: archive members by pattern, no path escape, extraction cap."""
import zipfile

import pytest

from aidenix_atlas._recipe_runtime import ResourceLimitError, _extract_members, _safe_file_name


def _zip(tmp_path, members):
    path = tmp_path / "2025q3_d.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return str(path)


def test_members_selected_by_pattern(tmp_path):
    path = _zip(tmp_path, {"2025Q3_d/FORMDSUBMISSION.tsv": "a\n1\n", "2025Q3_d/ISSUERS.tsv": "b\n2\n",
                           "2025Q3_d/OFFERING.tsv": "c\n3\n", "2025Q3_d/RECIPIENTS.tsv": "d\n4\n",
                           "2025Q3_d/readme.htm": "<p>"})
    (tmp_path / "out").mkdir()
    out = _extract_members(path, str(tmp_path / "out"), ["formdsubmission.tsv", "ISSUERS.tsv", "offering.*"],
                           1 << 20)
    assert sorted(f["name"] for f in out) == ["FORMDSUBMISSION.tsv", "ISSUERS.tsv", "OFFERING.tsv"]
    assert all(len(f["sha256"]) == 64 and f["size"] > 0 for f in out)
    assert (tmp_path / "out" / "ISSUERS.tsv").read_text() == "b\n2\n"


def test_all_members(tmp_path):
    path = _zip(tmp_path, {"x/a.tsv": "1", "x/b.tsv": "2"})
    assert len(_extract_members(path, str(tmp_path), ["*"], 1 << 20)) == 2


def test_no_match_raises(tmp_path):
    path = _zip(tmp_path, {"a.tsv": "1"})
    with pytest.raises(ValueError):
        _extract_members(path, str(tmp_path), ["missing.tsv"], 1 << 20)


def test_extraction_cap(tmp_path):
    path = _zip(tmp_path, {"big.tsv": "x" * 5000})
    with pytest.raises(ResourceLimitError):
        _extract_members(path, str(tmp_path), ["*"], 1000)


def test_name_stays_inside_folder(tmp_path):
    assert _safe_file_name("../../etc/passwd") == "passwd"
    assert _safe_file_name("..%2F..%2Fx.zip") == "x.zip"
    assert _safe_file_name(".hidden") == "hidden"
    path = _zip(tmp_path, {"../evil.tsv": "1"})
    (tmp_path / "out").mkdir()
    out = _extract_members(path, str(tmp_path / "out"), ["*"], 1 << 20)
    assert out[0]["path"] == str(tmp_path / "out" / "evil.tsv")
