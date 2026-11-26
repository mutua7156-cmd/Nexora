def score(likelihood, impact, controls):
    inherent = likelihood * impact
    residual = round(inherent * (1 - controls / 100), 2)
    band = "Critical" if residual >= 16 else "High" if residual >= 10 else "Moderate" if residual >= 5 else "Low"
    return inherent, residual, band

def test_score_no_controls():
    assert score(5, 5, 0) == (25, 25.0, "Critical")

def test_score_full_controls():
    assert score(5, 5, 100) == (25, 0.0, "Low")

def test_score_moderate():
    assert score(3, 3, 20) == (9, 7.2, "Moderate")
