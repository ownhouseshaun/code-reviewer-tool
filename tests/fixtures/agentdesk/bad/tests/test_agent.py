from app import tools


def test_calculate():
    assert tools.calculate("2 + 2") == 4
