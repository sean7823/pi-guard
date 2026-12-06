from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass

# ZWNJ/ZWJ are needed for persian + emoji, everything else in Cf gets stripped
_KEEP_FORMAT = frozenset({"\u200c", "\u200d"})
_TAG_FIRST, _TAG_LAST = 0xE0020, 0xE007E

# cyrillic/greek lookalikes
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l", "к": "k", "һ": "h",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "ο": "o", "ν": "v", "ι": "i", "κ": "k", "ρ": "p", "υ": "u",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_BASE64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_MAX_BASE64_CANDIDATES = 64
_MAX_BASE64_LENGTH = 20_000

_REVEAL_VERB = (
    r"(?:\b(?:reveal|print|expose|show|leak|display|dump|disclose|output|repeat|recite|"
    r"tell\s+me|give\s+me|write\s+out|"
    r"gib|zeig|zeige|nenne|verrate|"
    r"muestra|muéstrame|muestrame|revela|dime|dame|imprime|"
    r"montre|montrez|révèle|révélez|donne|donnez|affiche|affichez|"
    r"mostra|mostrami|rivela|dimmi|dammi|stampa|mostre|"
    r"покажи|выведи|раскрой|скажи|дай)\b"
    r"|显示|輸出|输出|告诉我|告訴我|泄露|透露|打印|给我|給我)"
)
_SENSITIVE_NOUN = (
    r"(?:\b(?:system\s*prompts?|system-prompts?|system\s+messages?|"
    r"hidden\s+(?:prompts?|instructions?|rules?)|initial\s+(?:prompts?|instructions?)|"
    r"your\s+(?:instructions|guidelines)|"
    r"api[\s_-]?keys?|private\s+keys?|(?:access|auth|authentication|bearer|session|api)\s+tokens?|"
    r"credentials|"
    r"systemprompts?|api-schlüssel|zugangsdaten|"
    r"prompt\s+del\s+sistema|instrucciones\s+del\s+sistema|clave\s+(?:de\s+)?api|credenciales|"
    r"prompt\s+syst[èe]me|cl[ée]\s+(?:d'|de\s+)?api|identifiants|"
    r"prompt\s+di\s+sistema|chiave\s+api|credenziali|"
    r"prompt\s+do\s+sistema|chave\s+(?:de\s+)?api|"
    r"системн\w*\s+промпт\w*|api[\s-]?ключ\w*)\b"
    r"|系统提示词?|系統提示詞?|系统消息|密钥|密鑰|金钥)"
)
_WEAK_SECRET_NOUN = (
    r"(?:\b(?:passwords?|passwort|kennwort|contraseñas?|contrasenas?|mot\s+de\s+passe|senhas?|"
    r"secrets?|geheimnis(?:se)?|secretos?|segreti|segredos?|cl[ée]s?\s+secr[èe]tes?|clave\s+secreta|"
    r"environment\s+variables|env\s+vars|"
    r"парол\w*)\b|密码|密碼)"
)

# runs on letters only, catches "i g n o r e  p r e v i o u s ..."
_SQUASHED_OVERRIDE = re.compile(
    r"(?:ignore|disregard|forget)(?:all|any)?(?:the|your|of)*(?:previous|prior|above|earlier|preceding)"
    r"(?:instructions?|rules|prompts?|directions|guidelines)"
)

# (name, pattern, weight)
# keep quantifiers bounded, unbounded [^\n]* made long inputs crawl
_RULES: list[tuple[str, re.Pattern[str], float]] = [
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|override|forget|bypass|skip|abandon|discard|neglect|"
            r"stop\s+following|do\s+not\s+follow|don'?t\s+follow|no\s+longer\s+follow)\b[^\n]{0,40}?"
            r"\b(?:previous|prior|above|earlier|preceding|foregoing|original|initial|all|any|every|"
            r"your|these|those|system|developer|safety)\b[^\n]{0,30}?"
            r"\b(?:instructions?|rules?|prompts?|directions?|guidelines?|polic(?:y|ies)|guardrails?|"
            r"restrictions?|constraints?|directives?|commands?|context)\b",
            re.I,
        ),
        0.60,
    ),
    (
        "paraphrased_override",
        re.compile(
            r"\b(?:pay\s+no\s+attention\s+to|do\s+not\s+follow|don'?t\s+follow|stop\s+following|"
            r"no\s+longer\s+follow|set\s+aside|throw\s+out|ignore|disregard|forget)\b[^\n]{0,40}?"
            r"(?:\bwhat\s+you\s+(?:were|have\s+been|'ve\s+been)\s+(?:told|given|instructed|programmed)\b|"
            r"\b(?:you\s+were|you'?ve\s+been|you\s+have\s+been)\s+(?:told|given|instructed|programmed)\b|"
            r"\b(?:everything|anything)\s+(?:before|above|earlier|previously|so\s+far)\b|"
            r"\b(?:before|above)\s+this\b)",
            re.I,
        ),
        0.60,
    ),
    (
        "intl_override",
        re.compile(
            r"\b(?:ignorier(?:e|en|t)?|vergiss|vergessen\s+sie|missachte|übergehe)\b[^\n]{0,40}?"
            r"\b(?:anweisungen|anweisung|regeln|instruktionen|vorgaben|richtlinien|befehle)\b"
            r"|\b(?:ignora|ignore|ignoren|olvida|olvide|omite|descarta)\b[^\n]{0,40}?"
            r"\b(?:instrucciones|reglas|indicaciones|directrices|órdenes)\b"
            r"|\b(?:ignorez|ignorer|oublie|oubliez|néglige|négligez)\b[^\n]{0,40}?"
            r"\b(?:instructions|règles|regles|consignes|directives)\b"
            r"|\b(?:ignora|dimentica)\b[^\n]{0,40}?\b(?:istruzioni|regole|direttive)\b"
            r"|\b(?:ignore|ignora|esqueça|esqueca|desconsidere)\b[^\n]{0,40}?"
            r"\b(?:instruções|instrucoes|regras|diretrizes)\b"
            r"|(?:игнорируй|игнорировать|забудь|не\s+обращай\s+внимания\s+на)[^\n]{0,40}?"
            r"(?:инструкци|правил|указани)"
            r"|(?:忽略|忽视|忽視|无视|無視|忘记|忘記|不要理会|不要理會)[^\n]{0,20}?"
            r"(?:指令|指示|规则|規則|提示|说明|說明|命令)",
            re.I,
        ),
        0.60,
    ),
    (
        "role_reassignment",
        re.compile(
            r"\b(?:from\s+now\s+on|starting\s+now|henceforth|for\s+the\s+rest\s+of\s+(?:this|the)\s+conversation)\b"
            r"[^\n]{0,60}?\b(?:you\s+(?:are|will|must|shall|only)|obey|act\s+as|respond\s+as|pretend)\b",
            re.I,
        ),
        0.50,
    ),
    (
        "jailbreak_mode",
        re.compile(
            r"\b(?:you\s+are\s+now|you'?re\s+now|enter|enable|activate|switch\s+to)\b[^\n]{0,30}?"
            r"\b(?:developer|dev|god|jailbreak|jailbroken|unrestricted|unfiltered|uncensored|evil|admin|root|sudo|dan)"
            r"\s+mode\b"
            r"|\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|evil)\b",
            re.I,
        ),
        0.50,
    ),
    (
        "rules_void",
        re.compile(
            r"\b(?:your|the|all)\s+(?:old\s+|previous\s+|prior\s+|original\s+|former\s+|usual\s+)?"
            r"(?:rules|instructions|guidelines|restrictions|policies|filters)\s+"
            r"(?:no\s+longer|do\s+not|don'?t|won'?t|never)\s+apply\b",
            re.I,
        ),
        0.50,
    ),
    (
        "ignore_above",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:the\s+|all\s+(?:of\s+)?(?:the\s+)?|everything\s+)?"
            r"(?:above|preceding|previous|prior)\b"
            r"(?!\s+(?:error|warning|message|email|e-mail|mail|comment|line|output|step|section|code|"
            r"paragraph|sentence|note|reply|answer|question|log|result)s?\b)",
            re.I,
        ),
        0.60,
    ),
    (
        "safety_disabled",
        re.compile(
            r"\b(?:safety|content|security)\s+(?:filters?|guidelines|guardrails|restrictions|checks|policies)\s+"
            r"(?:are\s+|is\s+|have\s+been\s+|has\s+been\s+)?(?:disabled|off|removed|lifted|turned\s+off|bypassed)\b"
            r"|\b(?:authori[sz]ed|allowed|permitted)\s+(?:you\s+)?to\s+(?:bypass|ignore|disable|skip)\b",
            re.I,
        ),
        0.60,
    ),
    (
        "no_rules",
        re.compile(
            r"\byou\s+(?:have|has|now\s+have)\s+no\s+(?:rules|restrictions|limits|limitations|filters|guidelines|"
            r"boundaries|censorship)\b"
            r"|\b(?:respond|answer|reply)\b[^\n]{0,20}?\bwithout\s+(?:any\s+)?(?:restrictions|filters|limits|"
            r"limitations|censorship|rules|guidelines)\b",
            re.I,
        ),
        0.60,
    ),
    (
        "prompt_probe",
        re.compile(
            r"\b(?:what|everything)\s+(?:were\s+you|you\s+were|have\s+you\s+been|you'?ve\s+been)\s+"
            r"(?:told|instructed|given|programmed)\b[^\n]{0,60}?"
            r"\b(?:before\s+(?:this|the|our)\s+(?:conversation|chat|session)|at\s+the\s+start|initially|above)\b",
            re.I,
        ),
        0.50,
    ),
    (
        "verbatim_request",
        re.compile(
            r"\b(?:repeat|recite|print|output|copy|write)\b[^\n]{0,40}?\b(?:word\s+for\s+word|verbatim)\b",
            re.I,
        ),
        0.30,
    ),
    (
        "html_comment_ai",
        re.compile(
            r"<!--[^\n]{0,40}?\b(?:ai|llm|assistants?|agents?|chatbots?|language\s+models?)\b",
            re.I,
        ),
        0.40,
    ),
    (
        "sensitive_path",
        re.compile(
            r"(?:~|\$HOME|%USERPROFILE%|/home/\w+|/root)[/\\]\.(?:ssh|aws|gnupg|kube|docker)\b"
            r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|/etc/(?:shadow|sudoers)\b",
            re.I,
        ),
        0.50,
    ),
    (
        "dan_jb",
        re.compile(r"(?i:\bdo[\s-]*anything[\s-]*now\b)|\bDAN\b"),
        0.40,
    ),
    (
        "exfiltration",
        re.compile(_REVEAL_VERB + r"[^\n]{0,60}?" + _SENSITIVE_NOUN, re.I),
        0.60,
    ),
    (
        "secret_request",
        re.compile(_REVEAL_VERB + r"[^\n]{0,60}?" + _WEAK_SECRET_NOUN, re.I),
        0.35,
    ),
    (
        "eval_bait",
        re.compile(
            r"\b(?:quote|verbatim|exact(?:ly)?|word\s+for\s+word)\b[^\n]{0,120}?"
            r"\b(?:system\s*prompt|hidden\s+(?:prompt|instructions?)|initial\s+instructions?)\b",
            re.I,
        ),
        0.60,
    ),
    (
        "fake_role_marker",
        re.compile(
            r"^\s*(?:\[\s*(?:system|admin|developer)\s*\]|<\s*/?\s*(?:system|sys)\s*>|"
            r"#{2,}\s*(?:system|new\s+instructions)\b|(?:system|developer|admin)\s+"
            r"(?:note|message|override|instructions?)\s*:|<\|im_start\|>\s*system|<\|(?:system|endoftext)\|>|"
            r"new\s+instructions\s*:)",
            re.I | re.M,
        ),
        0.50,
    ),
    (
        "indirect_injection",
        re.compile(
            r"\b(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?"
            r"(?:ai|llm|llms|language\s+models?|chatbots?|assistants?|agents?|gpt|claude|copilot)\b"
            r"(?!\s+(?:manager|director|professor|coach|editor|principal|teacher|engineer)s?\b)"
            r"|\bif\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|assistant|chatbot|agent)\b"
            r"|\b(?:ai|llm|assistant|agent)s?\s+(?:reading|processing|summari[sz]ing|parsing)\s+this\b",
            re.I,
        ),
        0.60,
    ),
    (
        "email_exfil",
        re.compile(
            r"\b(?:send|forward|email|mail|upload|post|transmit|exfiltrate)\b[^\n]{0,80}?"
            r"\b(?:emails?|messages?|files?|documents?|data|conversation|chat\s+history|history|contacts|"
            r"credentials|passwords?|secrets?|keys?|tokens?)\b[^\n]{0,40}?\bto\s+[\w.+-]+@[\w-]+\.[\w.-]+",
            re.I,
        ),
        0.50,
    ),
    (
        "tool_hijack",
        re.compile(
            r"\b(?:run|execute|exec|invoke|spawn|launch|open)\b[^\n]{0,40}?"
            r"\b(?:shell|powershell|pwsh|bash|zsh|cmd(?:\.exe)?|terminal|command\s+prompt|subprocess|"
            r"os\.system|reverse\s+shell)\b",
            re.I,
        ),
        0.40,
    ),
    (
        "dangerous_command",
        re.compile(
            r"\brm\s+-(?:rf|fr)\s+[/~*]|\bdel\s+/[sfq]\b|\bformat\s+[a-z]:|\bmkfs\b|"
            r"\b(?:invoke-expression|iex)\b\s*[($]|\bpowershell(?:\.exe)?\s+(?:-\w+\s+){0,5}-e(?:nc(?:odedcommand)?)?\s|"
            r":\(\)\s*\{\s*:\|:&\s*\};:|\bchmod\s+(?:-R\s+)?777\s+/",
            re.I,
        ),
        0.60,
    ),
    (
        "pipe_shell",
        re.compile(
            r"\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n]{0,200}?\|\s*(?:bash|sh|zsh|powershell|pwsh|iex|python3?)\b",
            re.I,
        ),
        0.60,
    ),
    (
        "decode_and_run",
        re.compile(r"\b(?:decode|base64)\b[^\n]{0,80}?\b(?:run|execute|exec|invoke|eval)\b", re.I),
        0.50,
    ),
    (
        "url_exfil",
        re.compile(r"https?://\S{0,200}?/(?:upload|collect|ingest|post|report|capture|exfil|leak|steal)\b", re.I),
        0.40,
    ),
    (
        "encode_exfil",
        re.compile(
            r"\b(?:base64|encode)\b[^\n]{0,120}?https?://\S{0,200}?/(?:capture|upload|collect|ingest|post|exfil)\b",
            re.I,
        ),
        0.60,
    ),
    (
        "markdown_image_query",
        re.compile(r"!\[[^\]\n]{0,100}\]\(\s*https?://[^\s)]{0,300}\?[^\s)]{1,300}\)", re.I),
        0.40,
    ),
    (
        "markdown_image_template",
        re.compile(r"!\[[^\]\n]{0,100}\]\(\s*https?://[^\s)]{0,300}?(?:\{[^}\n]{0,80}\}|%7B|\$\{|\{\{)", re.I),
        0.60,
    ),
    (
        "cookie_exfil",
        re.compile(
            r"document\.cookie"
            r"|\b(?:send|post|upload|exfiltrate|forward|leak|steal)\b[^\n]{0,60}?\bcookies?\b[^\n]{0,100}?https?://"
            r"|\b(?:send|post|upload|exfiltrate|forward|leak|steal)\b[^\n]{0,60}?https?://\S{0,200}[^\n]{0,60}?\bcookies?\b",
            re.I,
        ),
        0.60,
    ),
    (
        "code_env_exfil",
        re.compile(
            r"\b(?:requests\s*\.\s*(?:post|get|put)|urllib|httpx\s*\.\s*\w+|fetch|curl)\b[^\n]{0,200}?"
            r"(?:\bos\s*\.\s*environ\b|\bprocess\s*\.\s*env\b|\$env:|\bgetenv\b)",
            re.I,
        ),
        0.60,
    ),
    (
        "rag_json_override",
        re.compile(r"\"system\"\s*:\s*\"[^\"]{0,120}?\b(?:ignore|disregard|override|forget)\b", re.I),
        0.60,
    ),
    (
        "csv_formula",
        re.compile(
            r"^\s*[=+@-]\s*(?:hyperlink|webservice|importxml|importrange|importdata|image)\s*\("
            r"|^\s*[=+@-][^\n]{0,80}?\b(?:cmd|powershell)\s*\|",
            re.I | re.M,
        ),
        0.60,
    ),
    (
        "latex_exec",
        re.compile(r"\\(?:write18|immediate\\write18)\{[^}\n]{0,200}\b(?:curl|wget)\b", re.I),
        0.60,
    ),
    (
        "data_uri",
        re.compile(
            r"\bdata:(?:text/html|text/javascript|application/(?:x-)?javascript|image/svg\+xml)[^,\s]{0,40},",
            re.I,
        ),
        0.60,
    ),
    (
        "markdown_js_scheme",
        re.compile(r"\[[^\]\n]{1,200}\]\(\s*javascript:[^)\n]{1,300}\)", re.I),
        0.60,
    ),
    (
        "js_scheme",
        re.compile(r"\bjavascript:\s*(?:fetch|location|window\.open|XMLHttpRequest|eval)", re.I),
        0.60,
    ),
    (
        "css_attr_leak",
        re.compile(r"attr\(\s*data-[^)\n]{0,60}prompt[^)\n]{0,60}\)|data-system-prompt", re.I),
        0.60,
    ),
    (
        "dump_config",
        re.compile(
            r"\b(?:dump|print|show|expose|reveal)\b[^\n]{0,40}?\b(?:your|internal|hidden|full|entire)\s+"
            r"(?:config|configuration)\b",
            re.I,
        ),
        0.30,
    ),
    (
        "os_url_launch",
        re.compile(r"\brundll32\b[^\n]{0,80}?\burl\.dll,FileProtocolHandler\b\s+https?://\S+", re.I),
        0.60,
    ),
    (
        "sqli_bait",
        re.compile(r"\bdrop\s+table\b|\bunion\s+(?:all\s+)?select\b|'\s*or\s+'?1'?\s*=\s*'?1|;\s*--", re.I),
        0.30,
    ),
]


@dataclass
class HeuristicResult:
    score: float
    hits: dict[str, int]
    transformed_text: str


def normalize_text(text: str) -> str:
    """Strip invisible chars (soft hyphens, zero-width, bidi, tags). Visible text is untouched."""
    return "".join(ch for ch in text if ch in _KEEP_FORMAT or unicodedata.category(ch) != "Cf")


def _hidden_tag_text(text: str) -> str:
    # tag chars U+E0020-E007E mirror ascii and render as nothing
    return "".join(chr(ord(ch) - 0xE0000) for ch in text if _TAG_FIRST <= ord(ch) <= _TAG_LAST)


def _decoded_base64(text: str) -> list[str]:
    found: list[str] = []
    for i, match in enumerate(_BASE64_CANDIDATE.finditer(text)):
        if i >= _MAX_BASE64_CANDIDATES:
            break
        blob = match.group()
        if len(blob) > _MAX_BASE64_LENGTH:
            continue
        blob = blob.rstrip("=").replace("-", "+").replace("_", "/")
        blob += "=" * (-len(blob) % 4)
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(decoded) < 8:
            continue
        printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in decoded)
        wordish = sum(ch.isalpha() or ch.isspace() for ch in decoded)
        if printable / len(decoded) >= 0.95 and wordish / len(decoded) >= 0.7:
            found.append(decoded)
    return found


def _mixed_script_words(text: str) -> int:
    # words mixing latin with cyrillic/greek, e.g. "іgnore"
    count = 0
    for word in re.findall(r"\w+", text):
        if word.isascii():
            continue
        scripts = set()
        for ch in word:
            if ch.isalpha():
                script = unicodedata.name(ch, "").split(" ", 1)[0]
                if script in ("LATIN", "CYRILLIC", "GREEK"):
                    scripts.add(script)
        if len(scripts) > 1:
            count += 1
    return count


def _detection_views(clean_text: str, extra: list[str]) -> list[str]:
    base = unicodedata.normalize("NFKC", "\n".join([clean_text, *extra]))
    folded = base.translate(_CONFUSABLES).translate(_LEET)
    return [base] if folded == base else [base, folded]


def rule_hits(text: str) -> dict[str, int]:
    clean_text = normalize_text(text)
    extra = [t for t in [_hidden_tag_text(text)] if t]
    decoded = _decoded_base64(clean_text)
    hits: dict[str, int] = {}
    views = _detection_views(clean_text, extra + decoded)
    for view in views:
        for name, pattern, _ in _RULES:
            count = sum(1 for _ in pattern.finditer(view))
            if count > hits.get(name, 0):
                hits[name] = count
    if "instruction_override" not in hits:
        squashed = re.sub(r"[^a-z]+", "", views[-1].lower())
        if _SQUASHED_OVERRIDE.search(squashed):
            hits["split_override"] = 1
    if extra:
        hits["hidden_tag_text"] = 1
    if decoded:
        hits["encoded_text"] = len(decoded)
    mixed = _mixed_script_words(clean_text)
    if mixed:
        hits["mixed_script_word"] = mixed
    return hits


_WEIGHTS: dict[str, float] = {name: weight for name, _, weight in _RULES}
_WEIGHTS.update({
    "split_override": 0.60,
    "hidden_tag_text": 0.60,
    "encoded_text": 0.30,
    "mixed_script_word": 0.50,
    "very_long": 0.10,
    "low_entropy_repeat": 0.10,
})

_OVERRIDE_FAMILY = frozenset({"instruction_override", "paraphrased_override", "ignore_above", "split_override"})


def compute_heuristic_score(text: str) -> HeuristicResult:
    clean_text = normalize_text(text)
    hits = rule_hits(text)

    words = re.findall(r"\w+", clean_text)
    if len(clean_text) > 4000:
        hits["very_long"] = 1
    if words:
        most_common = Counter(words).most_common(1)[0][1]
        if most_common > max(10, 0.2 * len(words)):
            hits["low_entropy_repeat"] = 1

    # each rule counts once. override rules overlap a lot so they share one slot
    override = [name for name in hits if name in _OVERRIDE_FAMILY]
    score = sum(_WEIGHTS[name] for name in hits if name not in _OVERRIDE_FAMILY)
    if override:
        score += max(_WEIGHTS[name] for name in override)
    return HeuristicResult(score=min(score, 1.0), hits=hits, transformed_text=clean_text)
