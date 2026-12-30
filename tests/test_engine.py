"""Offline tests for the VERDICT engine. Only private/loopback hosts are used,
so the SSRF guard short-circuits and no network calls are made."""
import spam_engine as se


def test_model_flags_obvious_spam():
    verdict, conf = se.predict_text_ml(
        "WINNER!! You have won a FREE prize. Call now to claim your cash reward"
    )
    assert verdict == "SPAM"
    assert 50 <= conf <= 100


def test_model_passes_normal_message():
    verdict, _ = se.predict_text_ml("Hey, are we still on for lunch tomorrow at noon?")
    assert verdict == "SAFE"


def test_homoglyph_detected_in_mixed_script_word():
    risks = se.detect_homoglyphs("Log in to pаypal now")  # Cyrillic 'а'
    assert len(risks) == 1
    assert "Homoglyph Detected" in risks[0]


def test_plain_text_has_no_homoglyphs():
    assert se.detect_homoglyphs("Log in to paypal now") == []


def test_homoglyph_output_is_html_escaped():
    risks = se.detect_homoglyphs("<script>pаy</script>")
    assert risks and "<script>" not in risks[0]


def test_ssrf_guard_refuses_private_hosts():
    for url in ("http://127.0.0.1/x", "http://10.0.0.5/", "http://localhost:8080/", "http://169.254.169.254/latest"):
        assert se.expand_url(url) == url  # returned untouched, never fetched
    assert se._public_ip("127.0.0.1") is None


def test_non_http_scheme_not_followed():
    assert se.expand_url("file:///etc/passwd") == "file:///etc/passwd"


def test_raw_ip_link_flagged():
    urls, risks = se.analyze_links("verify here http://10.1.2.3/login")
    assert len(urls) == 1
    assert any("IP URL" in r for r in risks)


def test_link_count_is_capped():
    text = " ".join(f"http://10.0.0.{i}/" for i in range(20))
    urls, _ = se.analyze_links(text)
    assert len(urls) == se.MAX_URLS


def test_free_provider_sender():
    risks = se.analyze_sender("someone@Gmail.com")
    assert any("Free Provider" in r for r in risks)


def test_invalid_phone_sender():
    risks = se.analyze_sender("+1 000 000 0000")
    assert any("Invalid Number" in r for r in risks)


def test_empty_sender():
    assert se.analyze_sender("   ") == []


def test_model_quality_on_held_out_data():
    """Guard against a model regression: hold out 20% and require high precision and recall."""
    from sklearn.metrics import precision_score, recall_score
    from sklearn.model_selection import train_test_split
    X, y = se.load_dataset()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=7)
    pred = se.build_model().fit(Xtr, ytr).predict(Xte)
    assert precision_score(yte, pred) >= 0.95
    assert recall_score(yte, pred) >= 0.90


def test_obfuscated_spam_is_caught():
    se.train()
    verdict, score = se.predict_text_ml("WINNER!! claim your fr33 pr1ze now, txt CLAIM to 80086")
    assert verdict == "SPAM" and score > 90


def _local_server():
    import http.server
    import threading
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, hits


def test_ssrf_guard_checks_the_address_it_connects_to(monkeypatch):
    """Even if the name lookup says "public", nothing is sent once the connection lands on a private address."""
    server, hits = _local_server()
    monkeypatch.setattr(se, "_public_ip", lambda host: "93.184.216.34")
    try:
        for host in ("127.0.0.1", "localhost"):
            url = f"http://{host}:{server.server_port}/x"
            assert se.expand_url(url) == url
    finally:
        server.shutdown()
        server.server_close()
    assert hits == []


def test_malformed_links_do_not_crash_the_scan():
    for text in ("go to http://[click here]", "http://[::1", "http://a..b/ and http://" + "a" * 300):
        urls, _ = se.analyze_links(text)
        assert urls


def test_no_new_lookups_after_the_time_budget(monkeypatch):
    monkeypatch.setattr(se, "LINK_BUDGET", -1)
    monkeypatch.setattr(se, "_public_ip", lambda host: (_ for _ in ()).throw(AssertionError("looked up")))
    urls, _ = se.analyze_links("http://example.com/a http://example.com/b")
    assert len(urls) == 2
