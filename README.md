# VERDICT: Phishing & SMS Scam Detector

**Live:** https://verdict-scanner-chi.vercel.app (click **Try a sample scam message**)

Paste a suspicious email or text and VERDICT returns a verdict, a confidence score and the forensic evidence behind it.

## How it works
1. **Machine-learning classifier:** character n-gram TF-IDF (2-5 letters) feeding a calibrated linear SVM, trained on the 5,572-message [SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) at startup. Character n-grams catch obfuscated spam like "fr33 pr1ze". The score shown is the model's spam probability.
2. **Link forensics:** expands shortened URLs hop by hop, geolocates the final host and flags raw-IP links and high-risk hosting regions
3. **Homoglyph detection:** catches look-alike Cyrillic and Greek letters hidden in words and domains (`pаypal.com`)
4. **Sender analysis:** free-mail providers, invalid phone numbers and VoIP/burner carriers (via `phonenumbers`)
5. **OCR (local only):** extracts text from screenshots with Tesseract. It's turned off automatically on hosts without the binary.

Critical forensic hits (homoglyphs, burner numbers, raw-IP links) override a "safe" model prediction; the response says
which one decided (`reason: "model"` or `"forensics"`) and never invents a confidence number.

## Model quality (measured, not guessed)

5-fold stratified cross-validation on the spam class (`python evaluate.py`):

| Model | Precision | Recall | F1 |
|---|---|---|---|
| Word TF-IDF + Multinomial Naive Bayes (original) | 0.998 | 0.782 | 0.877 |
| **Char n-gram TF-IDF + calibrated linear SVM (current)** | **0.993** | **0.960** | **0.976** |

The original model almost never raised a false alarm but missed about 1 in 5 spam messages; the current one catches 96%
while keeping false alarms under 1%. A test holds out 20% of the data and fails if precision drops below 0.95 or recall
below 0.90, so a future change can't quietly make the model worse.

**Honest limits:** the dataset is SMS spam from around 2011, so modern phishing ("your account is suspended, verify at…")
scores lower than it should. That's exactly why the forensic link and sender checks exist alongside the model. The SSRF
guard checks the resolved IP before each request; a DNS answer that changes between the check and the request (DNS
rebinding) isn't covered, and only redirect headers are read, never response bodies.

## Security notes
- User-derived text is HTML-escaped before it's rendered
- URL expansion refuses private, loopback and link-local addresses on every redirect hop (SSRF guard)
- 5 MB upload limit. Uploads go to temp files and are deleted immediately. Nothing is stored.
- `/analyze` is rate-limited per IP (20 scans a minute), since each scan makes outbound requests.

## Stack
Python · Flask · scikit-learn · pandas · tldextract · phonenumbers · deployed on Vercel

## Run locally
```bash
pip install -r requirements.txt
python app.py      # http://localhost:5000
```

## Tests
```bash
pip install pytest
pytest -q
```
The suite is offline: it only uses private and loopback hosts, which the SSRF guard refuses before any request is made. CI runs it on every push.

Built by Tutu Mtetwa & Tate Nyoni (CS 455 final project).
