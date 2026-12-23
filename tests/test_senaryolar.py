"""4. aşama: her lab senaryosu simülatörde tekrarlanıyor ve lab sonucuyla uyuşuyor."""
import pytest

from engine.scenarios import SCENARIOS


@pytest.mark.parametrize("senaryo", SCENARIOS, ids=lambda s: s.id)
def test_senaryo_lab_ile_uyusur(senaryo):
    sonuc = senaryo.run()
    uymayan = [f"{c.label}: lab={c.lab} sim={c.sim}" for c in sonuc.checks if not c.ok]
    assert not uymayan, uymayan
