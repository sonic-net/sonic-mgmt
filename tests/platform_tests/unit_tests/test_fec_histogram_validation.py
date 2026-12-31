"""Unit tests for helpers owned by the platform FEC test module."""

import pytest

from tests.platform_tests import test_intf_fec


pytestmark = [
    pytest.mark.topology("any"),
]


@pytest.mark.parametrize(
    "init,current,previous,snapshot_name",
    [
        (True, [{"codewords": "0"}] * 2, None, "current"),
        (False, [{"codewords": "0"}] * 3, [{"codewords": "0"}] * 2, "previous"),
    ],
)
def test_fec_histogram_reports_unavailable_configured_bins(
    monkeypatch,
    init,
    current,
    previous,
    snapshot_name,
):
    monkeypatch.setattr(test_intf_fec, "get_fec_histogram", lambda *args, **kwargs: current)

    with pytest.raises(
        pytest.fail.Exception,
        match=f"critical_histogram_bins.*{snapshot_name} histogram",
    ):
        test_intf_fec.validate_fec_histogram(
            object(),
            "Ethernet0",
            init,
            previous,
            critical_bins=[2],
        )


@pytest.mark.parametrize("snapshot_name", ["current", "previous"])
@pytest.mark.parametrize("row", [{"codewords": "N/A"}, {"codewords": "invalid"}, {}])
def test_fec_histogram_reports_invalid_codewords(monkeypatch, snapshot_name, row):
    """Identify an invalid or missing critical counter in either snapshot."""
    current = [{"codewords": "0"}, {"codewords": "0"}]
    previous = [{"codewords": "0"}, {"codewords": "0"}]
    snapshots = {"current": current, "previous": previous}
    snapshots[snapshot_name][1] = row
    monkeypatch.setattr(test_intf_fec, "get_fec_histogram", lambda *args, **kwargs: current)

    with pytest.raises(pytest.fail.Exception) as exc:
        test_intf_fec.validate_fec_histogram(object(), "Ethernet0", False, previous, critical_bins=[1])

    assert str(exc.value) == (
        f"Invalid FEC histogram codewords for interface Ethernet0, {snapshot_name} snapshot, bin 1: "
        f"{row.get('codewords')!r}"
    )


def test_fec_histogram_accepts_highest_available_bin(monkeypatch):
    histogram = [{"codewords": "0"}] * 8
    monkeypatch.setattr(test_intf_fec, "get_fec_histogram", lambda *args, **kwargs: histogram)

    valid, snapshot = test_intf_fec.validate_fec_histogram(
        object(),
        "Ethernet0",
        True,
        critical_bins=[7],
    )

    assert valid
    assert snapshot is histogram
