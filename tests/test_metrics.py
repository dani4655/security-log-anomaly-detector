from detector.services.metrics import prf


def test_precision_recall_f1():
    precision, recall, f1 = prf(8, 2, 2)
    assert precision == 0.8
    assert recall == 0.8
    assert f1 == 0.8


def test_zero_division_is_zero():
    assert prf(0, 0, 0) == (0.0, 0.0, 0.0)
