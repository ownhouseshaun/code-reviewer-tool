from app import tools


def test_calculate_only_does_arithmetic():
    assert tools.calculate(1, "2 + 3 * 4") == 14
    try:
        tools.calculate(1, "__import__('os').system('id')")
    except ValueError:
        pass
    else:
        raise AssertionError("code was evaluated")


def test_read_doc_stays_in_the_docs_folder():
    assert tools.read_doc(1, "../../etc/passwd") == {"error": "No such document."}
