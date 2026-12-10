"""AI Security Assistant (spec section 15).

Two modes:
1. Offline rule-based explainer (default, always available, no API key):
   explains findings, severities, headers, TLS, DNS and common terms in
   English or Hindi from a curated local knowledge base.
2. Optional provider mode: if ANNA_AI_AI_PROVIDER / API key / base / model
   are configured via environment, questions are sent to that
   OpenAI-compatible endpoint. Responses are clearly labeled AI-generated.
   If the provider fails, a clear error is returned — never a fake answer.

The assistant never invents scan evidence: it only explains concepts and
summarizes data the caller passes in.
"""
import httpx

from . import config

KB: dict[str, dict] = {
    "content-security-policy": {
        "en": "Content-Security-Policy (CSP) is an HTTP response header that tells the browser which sources are allowed to load scripts, styles, images and other resources. It reduces the damage of cross-site scripting (XSS). A safe starting point is: Content-Security-Policy: default-src 'self' — test first with Content-Security-Policy-Report-Only so nothing breaks.",
        "hi": "Content-Security-Policy (CSP) एक HTTP header है जो browser को बताता है कि scripts, styles और images किन sources से load हो सकते हैं। यह cross-site scripting (XSS) के नुकसान को कम करता है। सुरक्षित शुरुआत: Content-Security-Policy: default-src 'self' — पहले Report-Only mode में test करें ताकि site break न हो।",
    },
    "strict-transport-security": {
        "en": "Strict-Transport-Security (HSTS) tells browsers to always use HTTPS for your site. It prevents downgrade attacks where a first HTTP visit is intercepted. Example: Strict-Transport-Security: max-age=31536000; includeSubDomains — only enable includeSubDomains when every subdomain works over HTTPS.",
        "hi": "Strict-Transport-Security (HSTS) browser को बताता है कि आपकी site के लिए हमेशा HTTPS ही use हो। यह downgrade attacks रोकता है। उदाहरण: Strict-Transport-Security: max-age=31536000; includeSubDomains — includeSubDomains तभी लगाएँ जब हर subdomain HTTPS पर चलता हो।",
    },
    "x-content-type-options": {
        "en": "X-Content-Type-Options: nosniff stops browsers from guessing (MIME-sniffing) a file's real type. Without it, an uploaded file could be executed as a script. Fix: add the header with the exact value 'nosniff'.",
        "hi": "X-Content-Type-Options: nosniff browser को file का type guess (MIME-sniffing) करने से रोकता है। इसके बिना कोई uploaded file script की तरह execute हो सकती है। सुधार: यह header 'nosniff' value के साथ जोड़ें।",
    },
    "ssl": {
        "en": "SSL/TLS certificates prove a website's identity and encrypt traffic. Check: the issuer is a trusted CA, the hostname matches, and the certificate is not expired. A valid certificate alone does not make a whole website secure — it only secures the connection.",
        "hi": "SSL/TLS certificate website की पहचान साबित करता है और traffic encrypt करता है। जाँचें: issuer कोई trusted CA हो, hostname match करता हो, और certificate expired न हो। सिर्फ valid certificate पूरे website को सुरक्षित नहीं बनाता — यह केवल connection सुरक्षित करता है।",
    },
    "tls": {
        "en": "TLS is the encryption protocol behind HTTPS. Use TLS 1.2 or 1.3; TLS 1.0 and 1.1 are outdated and should be disabled on servers.",
        "hi": "TLS वह encryption protocol है जो HTTPS के पीछे काम करता है। TLS 1.2 या 1.3 use करें; TLS 1.0 और 1.1 पुराने हैं और server पर बंद होने चाहिए।",
    },
    "dns": {
        "en": "DNS records map a domain to servers. Key records: A/AAAA (addresses), MX (mail servers), NS (nameservers), TXT (verification and policies like SPF), CAA (which CAs may issue certificates). SPF and DMARC TXT records protect your domain from email spoofing.",
        "hi": "DNS records domain को servers से जोड़ते हैं। मुख्य records: A/AAAA (address), MX (mail server), NS (nameserver), TXT (verification और SPF जैसी policies), CAA (कौन-से CA certificate दे सकते हैं)। SPF और DMARC आपके domain को email spoofing से बचाते हैं।",
    },
    "spf": {
        "en": "SPF (Sender Policy Framework) is a DNS TXT record listing which servers may send email for your domain. Without it, spoofing your domain is easier. Example: v=spf1 include:_spf.google.com -all",
        "hi": "SPF (Sender Policy Framework) एक DNS TXT record है जो बताता है कि आपके domain के लिए कौन-से servers email भेज सकते हैं। इसके बिना आपके domain की spoofing आसान होती है। उदाहरण: v=spf1 include:_spf.google.com -all",
    },
    "dmarc": {
        "en": "DMARC tells receiving mail servers what to do with mail that fails SPF/DKIM checks for your domain, and gives you reports. Start with p=none to monitor, then move to p=quarantine or p=reject.",
        "hi": "DMARC receiving mail servers को बताता है कि SPF/DKIM fail होने वाले mail का क्या करें, और आपको reports भी देता है। शुरुआत p=none से करें, फिर p=quarantine या p=reject पर जाएँ।",
    },
    "severity": {
        "en": "Severity levels in ANNA AI: Critical = fix immediately (e.g. expired certificate); High = serious weakness (e.g. no HTTPS redirect); Medium = important hardening gap (e.g. missing CSP); Low = minor gap (e.g. missing Referrer-Policy); Informational = observation only, not a vulnerability by itself.",
        "hi": "ANNA AI में severity levels: Critical = तुरंत ठीक करें (जैसे expired certificate); High = गंभीर कमज़ोरी (जैसे HTTPS redirect न होना); Medium = ज़रूरी hardening gap (जैसे CSP missing); Low = छोटा gap (जैसे Referrer-Policy missing); Informational = केवल observation, अपने आप में vulnerability नहीं।",
    },
    "xss": {
        "en": "Cross-Security Scripting (XSS) is when attacker script runs in a victim's browser in the context of a trusted site. Defenses: output encoding, input validation, and a strong Content-Security-Policy.",
        "hi": "Cross-Site Scripting (XSS) तब होता है जब attacker का script किसी trusted site के context में victim के browser में चलता है। बचाव: output encoding, input validation, और मज़बूत Content-Security-Policy।",
    },
    "clickjacking": {
        "en": "Clickjacking tricks a user into clicking something hidden inside an invisible frame of your site. Defenses: X-Frame-Options: SAMEORIGIN or CSP frame-ancestors.",
        "hi": "Clickjacking में user को आपकी site के अदृश्य frame के अंदर छिपी चीज़ पर click करने के लिए बहकाया जाता है। बचाव: X-Frame-Options: SAMEORIGIN या CSP frame-ancestors।",
    },
    "ssrf": {
        "en": "SSRF (Server-Side Request Forgery) makes a server request attacker-chosen internal URLs. ANNA AI defends against it by validating every URL, blocking private/loopback/link-local addresses (including cloud metadata 169.254.169.254), and re-validating redirect targets.",
        "hi": "SSRF (Server-Side Request Forgery) में server से attacker की चुनी internal URLs पर request करवाई जाती है। ANNA AI इससे बचता है: हर URL validate करके, private/loopback/link-local addresses (cloud metadata 169.254.169.254 समेत) block करके, और redirect targets दोबारा validate करके।",
    },
    "headers": {
        "en": "Security headers are HTTP response headers that switch on browser protections: CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy and Cross-Origin-Resource-Policy. A missing header is a hardening gap — it is not automatically an exploitable vulnerability.",
        "hi": "Security headers वे HTTP response headers हैं जो browser protections चालू करते हैं: CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy और Cross-Origin-Resource-Policy। Missing header एक hardening gap है — यह अपने आप में exploitable vulnerability नहीं होती।",
    },
}

FALLBACK = {
    "en": "I can explain security findings and terms such as: content-security-policy, strict-transport-security, x-content-type-options, ssl, tls, dns, spf, dmarc, severity, xss, clickjacking, ssrf and headers. Ask me about any of these, or paste a finding title from your scan report.",
    "hi": "मैं इन security topics की व्याख्या कर सकता हूँ: content-security-policy, strict-transport-security, x-content-type-options, ssl, tls, dns, spf, dmarc, severity, xss, clickjacking, ssrf और headers। इनमें से किसी के बारे में पूछें, या अपने scan report की finding का title भेजें।",
}


def _rule_based(question: str, lang: str) -> str:
    q = question.lower()
    # Longest-key match so 'strict-transport-security' wins over 'tls' etc.
    for key in sorted(KB, key=len, reverse=True):
        if key in q or key.replace("-", " ") in q:
            return KB[key][lang]
    if "certificate" in q or "प्रमाणपत्र" in question:
        return KB["ssl"][lang]
    if "header" in q or "हेडर" in question:
        return KB["headers"][lang]
    if "risk" in q or "severity" in q or "गंभीर" in question:
        return KB["severity"][lang]
    return FALLBACK[lang]


def ask(question: str, lang: str = "en", context: str = "") -> dict:
    """Answer a security question. Returns answer + source labeling."""
    lang = "hi" if lang == "hi" else "en"
    if config.AI_PROVIDER and config.AI_API_KEY and config.AI_API_BASE and config.AI_MODEL:
        try:
            answer = _ask_provider(question, lang, context)
            return {
                "answer": answer,
                "source": "ai_provider",
                "ai_generated": True,
                "label": "AI-generated recommendation (configured provider). Verify before applying.",
            }
        except Exception as exc:
            return {
                "answer": None,
                "source": "ai_provider",
                "ai_generated": False,
                "error": f"AI provider is configured but the request failed: {exc}. The offline explainer was not used to fake a provider answer.",
            }
    return {
        "answer": _rule_based(question, lang),
        "source": "offline_knowledge_base",
        "ai_generated": False,
        "label": "Answer from ANNA AI's built-in offline security knowledge base (no external AI configured).",
    }


def _ask_provider(question: str, lang: str, context: str) -> str:
    url = config.AI_API_BASE.rstrip("/") + "/chat/completions"
    system = (
        "You are ANNA AI, a defensive cybersecurity assistant. Explain findings, "
        "risks and defensive fixes. Never invent scan evidence. "
        + ("Answer in Hindi (Devanagari)." if lang == "hi" else "Answer in English.")
    )
    user = question if not context else f"Context (scan data):\n{context}\n\nQuestion: {question}"
    with httpx.Client(timeout=30) as client:
        resp = client.post(
            url,
            headers={"Authorization": f"Bearer {config.AI_API_KEY}"},
            json={
                "model": config.AI_MODEL,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
        )
        resp.raise_for_status()
        data = resp.json()
    return data["choices"][0]["message"]["content"]
