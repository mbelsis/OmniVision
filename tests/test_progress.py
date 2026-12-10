from omnivision import progress
from omnivision.progress import ProgressTracker


def test_disabled_tracker_counts_without_output(capsys):
    tracker = ProgressTracker(4, disable=True)
    tracker.update()
    tracker.update(2, "working")
    assert tracker.current_step == 3 and tracker.get_progress() == 75.0
    assert tracker.pbar is None
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_zero_total_does_not_divide_by_zero():
    tracker = ProgressTracker(0, disable=True)
    tracker.update()
    assert tracker.get_progress() == 0.0


def test_progress_is_capped_at_100():
    tracker = ProgressTracker(1, disable=True)
    tracker.update(5)
    assert tracker.get_progress() == 100.0


def test_set_total_updates_the_bar():
    # The old tracker changed its own total but never the tqdm bar's.
    with ProgressTracker(1, "Test") as tracker:
        tracker.set_total(12)
        assert tracker.total_steps == 12 and tracker.pbar.total == 12
        tracker.update(3, "step")
        assert tracker.pbar.n == 3
    assert tracker.pbar is None


def test_fallback_without_tqdm_prints_to_stderr(monkeypatch, capsys):
    monkeypatch.setattr(progress, "tqdm", None)
    tracker = ProgressTracker(2, "Scan")
    tracker.update(message="half")
    tracker.close()
    captured = capsys.readouterr()
    assert captured.out == "" and "Scan: 1/2 (50%) - half" in captured.err
    assert tracker.get_elapsed_time() >= 0
