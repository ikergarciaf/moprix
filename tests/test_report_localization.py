from moprix.localization import translate_report_text


def test_spanish_report_translates_remaining_crawler_and_status_labels():
    source = "no eligible field names detected · depth 2 · Server info-leak · Note:"
    translated = translate_report_text(source, "es")

    assert "no se detectaron nombres de campos aptos" in translated
    assert "profundidad 2" in translated
    assert "Exposición de información del servidor" in translated
    assert "Nota:" in translated


def test_english_report_keeps_original_technical_labels():
    source = "no eligible field names detected · depth 2 · info-leak · Note:"
    assert translate_report_text(source, "en") == source
