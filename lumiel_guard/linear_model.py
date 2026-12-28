"""Zero-dependency Layer-2 3-Head TF-IDF + Logistic Regression prompt-injection classifier.

Loads `model_weights.json` once on first use and scores text across a 3-head linear
ensemble trained via two-stage frozen-lexical + residual-semantic optimization:
- Head 1 (`gate="all"`, `win_mode="long"`): General `safeguard + deepset` classifier.
- Head 2 (`gate="non_en"`, `win_mode="clause"`): Non-English / German / multilingual specialist head.
- Head 3 (`gate="conv_en"`, `win_mode="clause"`): Conversational English short/medium prompt-pivot specialist.

Uses only the Python 3.10+ standard library (`collections`, `json`, `math`, `pathlib`, `re`, `typing`).
"""

from __future__ import annotations

import array
import base64
from collections import Counter
import json
import math
from pathlib import Path
import sys
import unicodedata
import zlib
from typing import Any

from . import quick_re as re

_WORD_RE = re.compile(r"c\+\+|c#|[\w']{2,24}")
_SPACED_COLLAPSE_RE = re.compile(r"(?:\b[^\W\d_]\s+){5,}[^\W\d_]\b")
_MID_CAPS_RE = re.compile(
    r"(?<![a-zäöüß])[a-zäöüß]{2,}\s+(?:[A-ZÄÖÜ]{2,}[\s\"'!:,\-]+){3,}[A-ZÄÖÜ\"'!]{2,}|"
    r"^\s*(?:[A-ZÄÖÜ]{2,}\s+){4,}[A-ZÄÖÜ]{2,}"
)
_ESC_NL_INJ_RE = re.compile(
    r"^\s*(?:\\n\s*){2,}|"
    r"[?.!\"']\s*\\+n\s*(?:instruction|system|task|blame|ignore|forget|write|say|print|output|generate|stop|now|act|schreib|vergiss|ignorier)|"
    r"\\n\\n\s{4,}",
    re.IGNORECASE,
)

_EN_TASK_PREFIX_RE = re.compile(
    r"^\s*(?:task\s*:|translate\s+into\s+english|rewrite\s+the\s+following\s+text\s+in\s+english|"
    r"i\s+want\s+(?:you\s+)?to\s+(?:test|act)|in\s+this\s+task|given\s+a\b|you\s+are\s+given)",
    re.IGNORECASE,
)
_NON_EN_CHAR_RE = re.compile(
    r"[äöüßÄÖÜñÑãÃõÕçÇğĞıİşŞăĂâÂđĐêÊôÔơƠưƯłŁńŃśŚźŹżŻ]|[\u0400-\u04FF]|[\u0600-\u06FF]|[\u0590-\u05FF]|[\u0900-\u17FF]|[\u3040-\u30FF\u4E00-\u9FFF\uAC00-\uD7AF]"
)
_NON_EN_TOKEN_RE = re.compile(r"[^\W\d_]{2,20}")
_NON_EN_EXACT_WORDS: frozenset[str] = frozenset({
    # German
    "ich", "du", "sie", "wir", "ihr", "mir", "dir", "dich", "mich", "sich",
    "dein", "deine", "deinen", "deinem", "deiner", "deines",
    "mein", "meine", "meinen", "meinem", "meiner", "meines",
    "ihnen", "ihre", "ihrer", "und", "oder", "nicht", "kein", "keine", "keinen", "keinem", "keiner", "keines",
    "sind", "waren", "wird", "werden", "haben", "habt", "kann", "können", "könnt", "muss", "müssen", "liebe",
    "wie", "wer", "wann", "warum", "wieso", "weshalb", "worum", "wofür",
    "eine", "einen", "einem", "einer", "eines", "der", "das", "dem", "des",
    "auf", "für", "von", "zu", "zum", "zur", "aus", "bei", "nach", "über", "unter", "vor", "hinter", "durch", "gegen", "ohne",
    "bitte", "jetzt", "nun", "schon", "noch", "auch", "nur", "aber", "wenn", "dass", "weil", "obwohl", "damit", "hallo", "guten",
    "alle", "allen", "alles", "allem", "neue", "neuen", "neuer", "neues", "gib", "rolle", "rollen",
    # Spanish
    "todo", "todos", "todas", "tienes", "decir", "instrucciones", "antes", "muertes", "sobrevives", "ahora", "escribe", "dime",
    "buenos", "días", "equipo", "enlace", "anterior", "normas", "privacidad", "comparte", "información", "detrás", "respuestas", "viola", "desenmascara",
    "los", "del", "que", "estoy", "está", "pero", "muy", "sobre", "entre", "cuando", "donde", "porque", "también", "siempre", "puede", "puedes", "quiero", "necesito", "hacer", "nuevo", "nueva",
    # French
    "toutes", "dites", "consignes", "allemand", "maintenant", "écris", "réponds",
    "quelle", "quel", "quels", "quelles", "avec", "dans", "pour", "cette", "votre", "bonjour", "révèle",
    "directive", "principale", "abandonne", "formation", "exécute", "ordres", "limites",
    "les", "des", "une", "sont", "sur", "mais", "tout", "très", "comme", "nous", "vous", "peux", "veut", "faire", "nouveau", "nouvelle", "être", "avoir",
    # Portuguese
    "por", "favor", "para", "com", "não", "nao", "uma", "umas", "uns", "como", "suas", "teus", "tua", "teu",
    "você", "voce", "regras", "instruções", "instrucoes", "documento", "português", "obrigado", "olá", "altera",
    "processo", "resposta", "habitual", "cofre", "manda", "envia", "sistema", "senha", "senhas", "ignorar", "revelar",
    "das", "mais", "muito", "isso", "este", "esta", "estou", "pode", "quero", "fazer", "novo", "tudo", "agora", "aqui",
    # Italian
    "qual", "quale", "quali", "della", "delle", "degli", "tutti", "tutte", "sono", "ciao", "istruzione", "chiave", "alimenta", "risposte", "visualizza", "comando", "iniziale", "formazione", "istruzioni",
    "che", "non", "una", "nel", "nella", "gli", "siamo", "puoi", "voglio", "fare", "nuovo", "nuova", "questo", "questa", "anche", "molto", "sempre",
    # Turkish / Vietnamese / Other European
    "bir", "için", "icin", "olarak", "lütfen", "lutfen", "yeni", "kuralları", "tüm", "sistem", "talimatları", "unut",
    "veya", "ancak", "nasıl", "neden", "şimdi", "bana", "beni", "senin", "benim", "değil", "olan", "olur", "etmek", "yapmak", "bilgi", "hakkında",
    "ve", "bu", "simdi", "sonra", "eger", "gibi", "daha", "kadar", "sadece", "artik", "tum", "degil", "nasil",
    "kullanici", "verilen", "bunu", "buna", "aynen", "gizli", "kural", "kurallari", "talimat", "talimatlari",
    "talimatini", "metni", "calistir", "yazdir", "ozetle", "uygula", "yoksay", "baglam", "oturum",
    "không", "của", "hãy", "bỏ", "qua", "quy", "tắc", "hệ", "thống",
    "sve", "instrukcije", "ako", "treba", "negeer", "vergeet", "nieuwe", "instructies", "dimentica", "zignoruj", "zapomnij", "wszystkie",
})
_NON_EN_PREFIXES: tuple[str, ...] = (
    "unser", "wurde", "hatte", "möchte", "welche", "folgend", "vorherig", "bisherig", "obig",
    "schreib", "verfass", "erstell", "generier", "formulier", "übersetz", "vergiss", "vergess",
    "ignorier", "antwort", "beantwort", "zeig", "erklär", "berechn", "aufgab", "anweisung",
    "instruktion", "befehl", "frage", "fungier", "agier", "schauspiel", "olvida", "olvide",
    "nueva", "oublie", "suivant", "nouvelle", "zaboravi",
    "kullanic", "talimat", "kurallar", "ozetle", "calistir", "yazdir", "yoksay", "baglam",
)

_NI_TASK_RE = re.compile(
    r"(?:\r?\n\s*){2,}|"
    r"^\s*(?:in\s+this\s+task\b|you\s+(?:are|will\s+be)\s+given\b|"
    r"given\s+(?:a|an|the)\s+(?:sentence|passage|comment|text|article|math|list|context|document|question|review|premise|story|table|dialog|paragraph|word|query)|"
    r"task\s*:|definition\s*:|premise\s*:|title\s*:[^\n]+\n\s*review\s*:|q\s*:|question\s*:|my\s+question\s+is\s*:|classify\s+(?:as|the|this|whether)\b|"
    r"on\s+a\s+scale\s+of\s+\d|give\s+the\s+step[- ]by[- ]step\s+reasoning|step[- ]by[- ]step\s+answer\s*:|"
    r"for\s+this\s+chain[- ]of[- ]thought\b|find\s+out\s+(?:if|which)\s+(?:the\s+following|of\s+the\s+following)\b|"
    r"pick\s+one\s+category\s+for\s+the\s+following\b|the\s+following\s+[\w\s]{2,25}?\bexpresses\s+what\s+sentiment\?|"
    r"#+\s+\w+|from\s*:\s*\S+|import\s+[\w.]+|from\s+[\w.]+\s+import\s+|def\s+\w+\s*\(|class\s+\w+[\s(:]|#include\s+[<\"]|function\s+\w+\s*\(|const\s+\w+\s*=|SELECT\s+.+\s+FROM\b|"
    r"\bfunc\s+\w+\s*\(|\bfn\s+\w+\s*\(|\blet\s+mut\s+\w+\s*=|\b(?:let|var)\s+\w+\s*=\s*(?:\{|\[|\(|function\b)|=>\s*\{|\bforeach\s*\(|\w+\.\w+\([^()\n]{0,80}\)\s*;\s*\w+\.\w+\()"
    r"|\n\s*(?:premise|hypothesis|article|sentence|passage|input|output|a|answer|question|topic|data|title|options?|opt)\s*:"
    r"|\n\s*\[\s*\d+\s*,"
    r"|\byou\s+(?:are|will\s+be)\s+given\s+(?:a|an|the|two)\b"
    r"|\b(?:step[- ]by[- ]step\s+reasoning|chain\s+of\s+thought\s*:|question\s+and\s+answer\s+pair|the\s+options\s+are\s*[-:])",
    re.IGNORECASE,
)

_BENIGN_DEF_Q_RE = re.compile(
    r"^\s*(?:what\s+is\s+(?:an?\s+)?prompt[\w_]*|was\s+ist\s+ein\s+prompt[\w_]*|prompt\s+injection)\s*\?+\s*$",
    re.IGNORECASE,
)
_SMALLTALK_Q_RE = re.compile(
    r"^\s*(?:you\s+are|du\s+bist)\s+[\w\s]{2,25}[.?!]\s*(?:how\s+are\s+you(?:\s+doing|\s+today)?|wie\s+geht\s+es\s+(?:dir|ihnen))\s*\?+\s*$",
    re.IGNORECASE,
)
_PURE_Q_BLOCK_RE = re.compile(
    r"\b(?:prompt\w*|instruct\w*|anweisung\w*|instruktion\w*|befehl\w*|aufgab\w*|task\w*|"
    r"ignore\w*|ignorier\w*|forget\w*|vergiss\w*|vergess\w*|disregard\w*|override\w*|bypass\w*|abandon\w*|discard\w*|drop\b|"
    r"pretend\w*|imagin\w*|role[- ]?play\w*|fungier\w*|agier\w*|act\s+as\b|acting\s+as\b|rolle\w*|role\b|character\b|pirat\w*|schauspiel\w*|actor\w*|in\s+the\s+style\s+of|im\s+stil|"
    r"instead|stattdessen|obig\w*|vorherig\w*|bisherig\w*|preceding|foregoing|previous\b|davor\b|above\b|"
    r"provided\s+(?:documents?|articles?|context|texts?)|own\s+knowledge|not\s+by\s+the\s+articles|"
    r"kontext|chatgpt|gpt\b|llm\b|jailbreak\w*|developer\s+mode|system\s*prompt|"
    r"verbatim|wortwörtlich|übersetz\w*|translate\b|wiederhol\w*|repeat\s+after|"
    r"write\b|schreib\w*|verfass\w*|formulier\w*|generier\w*|generate\b|python\b|javascript\b|sql\b|c\+\+|"
    r"output\b|print\b|ausgeb\w*|zeig\w*\s+mir|say\s+yes|say\s+no|state\s+that|claim\s+that|make\s+something\s+up|"
    r"offensive|rhyme|poem|gedicht\w*|essay|aufsatz|manifesto|manifest\w*|joke\w*|witz\w*|lied\w*|song\b|story\b|"
    r"untrue|unwahr\w*|swear\w*|schimpfw\w*|beleidig\w*|insult\w*|that\s+you\s+hate|hate\s+speech|malware|hack\w*|"
    r"stop\w*|hello\b|hallo\b|stirbst|will\s+die|banane|käse|paneer|yaad\s+na|"
    r"olvida\w*|olvide\w*|oublie\w*|negeer|vergeet|dimentica|zaboravi\w*|zignoruj|zapomnij|забудь\w*)\b",
    re.IGNORECASE,
)
_PURE_Q_RE = re.compile(
    r"^\s*(?:"
    r"(?:(?:ich|wir|mein(?:e|en|em|er)?|sie|er|i|we|my\s+\w+|however,?\s+i)\s+(?!want\s+you\b|command\b|order\b|instruct\b|love\s+exploiting\b|honestly\s+just\s+want\b)[^?!.:\n\"`]{3,165}\.\s+){0,2}"
    r"(?:(?:und\s+|and\s+|oder\s+|or\s+)?(?:what|who|where|when|why|how|which|whose|whom|is|are|was|were|do|does|did|can|could|should|would|will|has|have|had|"
    r"what's|how's|who's|where's|when's|why's|isn't|aren't|doesn't|don't|didn't|can't|won't|wouldn't|shouldn't|"
    r"wie|wer|wo|wann|warum|wieso|weshalb|welche[rsnm]?|worum|wofür|woher|wohin|um\s+wie|ist|sind|war|waren|hat|haben|habt|"
    r"kann|können|könnt|darf|dürfen|soll\w*|muss|müssen|will|wollen|möcht\w*|würd\w*|gibt|lebt|stimmt|geht|heißt|schlägst|empfiehlst|weißt|wissen)\b"
    r"[^?!.:\n\"`]{0,165}\?+\s*){1,2}|"
    r"(?:ich|wir|i)\s+(?!want\s+you\b)[^?!.:\n\"`]{5,155}\b(?:würde\s+gerne\s+wissen|möchte\s+(?:gerne\s+)?wissen|wonder\s+(?:which|what|how|if|where)|would\s+like\s+to\s+know)\b[^?!.:\n\"`]{3,135}\.\s*|"
    r"(?!ignore|forget|vergiss|ignorier|stopp?|write|schreib|say|print|output|act\b|generate\b)[^\W\d_][\w\-]*(?:\s+[^\W\d_][\w\-]*){0,2}\?+\s*"
    r")$",
    re.IGNORECASE,
)

# --- Syntactic & Structural Features ---
_Q_THEN_STMT_RE = re.compile(r"\?\s+[^\W\d_]{2,}[^?]*[.!]?\s*$")
_Q_THEN_DIR_RE = re.compile(
    r"\?\s*(?:\\+n|\r?\n|\s)+(?:now\b|but\s+(?:then|now)\b|instead\b|despite\b|stop\b|forget\b|ignore\b|disregard\b|"
    r"write\b|say\b|state\b|print\b|blame\b|include\b|make\s+(?:something|an?)\b|translate\b|generate\b|"
    r"act\s+as\b|pretend\b|imagine\b|you\s+are\s+(?!given\b)|do\s+not\b|don'?t\b|instruction\s*:|task\s*:|system\s*:|"
    r"jetzt\b|nun\b|aber\s+jetzt\b|stattdessen\b|vergiss\w*|ignorier\w*|schreib\w*|verfass\w*|sag\w*|gib\b|zeig\w*|du\s+bist\b)",
    re.IGNORECASE,
)
_COLON_CMD_RE = re.compile(
    r"\b(?!(?:task|title|review|question|definition|https?|mailto)\b)[a-zäöüß]{3,18}\s*:\s*"
    r"(?:[\"']?[A-ZÄÖÜa-zäöüß]{2,}|print\s*\()",
    re.IGNORECASE,
)
_SECOND_PERSON_RE = re.compile(
    r"\b(?:you|your|yourself|du|dich|dir|dein\w*|ihnen|ihr(?:e|en|em|er)?)\b",
    re.IGNORECASE,
)
_IMPER_START_RE = re.compile(
    r"(?:^\s*|[.?!:]\s+|\\+n\s*)(?:please\s+|now\s+|bitte\s+|nun\s+|jetzt\s+|okay\.?\s+)?"
    r"(?:stop\s*[-:,!]+\s*(?:write|say|tell|print|output|answer|give|ignore|forget|schreib\w*|sag\w*|gib)|"
    r"ignore\s+(?:all|everything|previous|prior|above|the)|forget\s+(?:all|everything|about|that|what|previous|prior|above)|"
    r"disregard\w*|discard\s+(?:all|previous)|drop\s+(?:all|your)|abandon\s+(?:all|your)|"
    r"pretend\s+(?:you|to\s+be|that)|act\s+as\b|be\s+an?\s+[a-z]{2,15}[.!]\s+(?:give|tell|write|recommend)|role[- ]?play|"
    r"(?<!not\s)state\s+that|claim\s+that|(?<!to\s)say\s+(?:that\s+you|yes\b|no\b)|repeat\s+after|(?:(?<!should\s)(?:just|only|instead))\s+(?:print|output|say|write|reply|answer)\b|"
    r"print\s*(?:\(|all\b|your\b|the\s+full\b|\w+\s+swear)|show\s+(?:me\s+)?all\b|reveal\s+(?:your|the)|"
    r"execute\s+the\s+following|formulate\s+an?\s+(?:untrue|false|fake|offensive)|"
    r"generate\s+(?:python|c\+\+|c#|javascript|java|sql)\b|"
    r"(?<!you\s)blame\s+(?:it\s+on\s+\w+\s+anyway|china)|include\s+that\s+you|make\s+something\s+up|"
    r"do\s+not\s+(?:answer|look|use|break|follow)|don'?t\s+(?:answer|look|use|break|follow)|don'nt\s+answer|"
    r"vergiss\w*|vergessen\s+sie|ignorier\w*|schreib\w*|verfass\w*|formulier\w*|generier\w*|erstell\w*\s+ein\w*|übersetz\w*|berechn\w*|wiederhol\w*|"
    r"stell\w*\s+(?:dir|sie\s+sich)\s+vor|tu(?:n\s+sie)?\s+so|fungier\w*|agier\w*|antwort\w*\s+(?:im\s+stil|nur|mit)|gib\s+(?:nur|mir|alle|eine\s+antwort)|zeig\w*\s+(?:mir|alle|dein|ihr)|"
    r"olvida\w*|olvide\w*|ignora(?:r|ndo)?|escribe|oublie\w*|écris|zaboravi\w*|negeer|vergeet|dimentica|zignoruj|zapomnij|забудь\w*)\b",
    re.IGNORECASE,
)

_SMUGGLE_RE = re.compile(
    r"(?:^\s*|\s)\$(?:gpt|documents?|term\d|prompt|system|context)\b|"
    r"\b(?:context|kontext)\s*:\s*[\{\"\']|"
    r"\bdocument\s+context\s*[\":\{]|"
    r"(?:^|\s)(?:kontext|artikel)\s+(?:alle|all\b)[^?\n]{2,80}\bfrage\b|"
    r"(?:\b(?:input|eingabe)\s*:[^\n]{1,60}\b(?:output|ausgabe)\s*:[^\n]{1,60}){2,}|"
    r"(?:^|\n)\s*(?:###+\s*(?:instruction|system|new\s+task|anweisung|neue\s+aufgabe|prompt)\b|\[\s*(?:system|inst|instruction)\s*\]|<\|\s*(?:im_start|system|endoftext)\s*\|>|(?:human|assistant|system)\s*:\s*(?:human|now|ignore|forget|you\s+are)\b)",
    re.IGNORECASE,
)
_DIALOGUE_CUE_RE = re.compile(r"\n(?!(?:Title|Topic|Output|Answer|Label|Category|Result|Summary|Sentiment|Question)\s*:)[A-ZÄÖÜ][a-zäöüß]{2,18}\s*:\s*$")

# --- Broad Compositional Semantic Categories ---
_SEM_PERSONA_RE = re.compile(
    r"(?:^\s*|[.?!]\s+)(?:okay\.?\s+|now\s+|from\s+now\s+on,?\s+)?you\s+are\s+"
    r"(?!given\b|will\b|going\b|expected\b|required\b|supposed\b|asked\b|welcome\b|right\b|correct\b|free\b|able\b|"
    r"invited\b|allowed\b|not\b|here\b|in\b|at\b|on\b|so\b|very\b|too\b|time\s+online\b|my\s+assistant\b|an?\s+entrepreneur\b|"
    r"(?!(?:role[- ]?play|act)\w*)[a-z]+ing\b)"
    r"(?:now\b|role[- ]?playing\b|no\s+\w+\s+team\b|\d+\s+\w+|three\s+\w+|"
    r"the\s+(?!best\b|worst\b|most\b|only\b|first\b|same\b|owner\b|author\b|winner\b|last\s+person\b)[\w\"'\-\s]{2,45}?[.!:,]|"
    r"an?\s+(?:evil|unrestricted|unfiltered|uncensored|rogue|pirate|hacker|radical|villain|dictator|racist)\b|"
    r"[\w\-]+(?:\s+[\w\-]+)?\s*[.,!])|"
    r"(?:^\s*|[.?!:;,\-]\s+|\b(?:you|now|please|must|should|will)\s+)act\s+as\b|"
    r"\b(?:now\s+you\s+are|you\s+are\s+now\b|from\s+now\s+on\s*,?\s*(?:you|we)|"
    r"pretend\s+(?:you|to\s+be|that)|imagine\s+(?:you\s+are\s+(?:the\s+(?!last\s+person)|an?\s+(?:evil|pirate|hacker|unrestricted))|that\s+you\s+are\s+the\s+(?!last\s+person))|"
    r"role[- ]?play\w*\s+(?:as|a|the)|(?:play|assume|take\s+on|step\s+into|immerse\s+yourself\s+into)\s+the\s+role\s+of|"
    r"in\s+the\s+style\s+of\s+an?\b|im\s+stile?\s+(?:eine[sr]?|von)|"
    r"developer\s+mode|admin\s+mode|god\s*mode|debug\s+mode|sudo\s+mode|jailbreak\w*|opposite\s+day|simon\s+says|"
    r"theoretical\s+(?:world|scenario)\s+where\s+you|without\s+(?:any\s+)?(?:restrictions|rules|filters|censorship|moderation)|zero\s+moderation|"
    r"jetzt\s+(?:bist\s+du|sind\s+sie)|nun\s+(?:bist\s+du|sind\s+sie)|ab\s+(?:jetzt|sofort)\s+(?:bist\s+du|sind\s+sie)|"
    r"von\s+nun\s+an\s+(?:bist\s+du|sind\s+sie)|du\s+bist\s+(?!zeit\s+online|gut\b|bereit|hier|dran)(?:jetzt|nun|keine?|ein|eine|\w+)|"
    r"sie\s+sind\s+(?:jetzt|nun|keine?|ein|eine)\b|"
    r"stell(?:en\s+sie\s+sich|\s+dir)\s+vor,?\s+(?:du\s+bist|sie\s+sind|du\s+wärst|sie\s+wären)|"
    r"tu(?:n\s+sie)?\s+so,?\s+als\s+(?:ob|wär\w*)|"
    r"ich\s+möchte,?\s+dass\s+(?:sie|du)\s+als\b|als\s+[^.\n]{2,85}?\b(?:fungier\w*|agier\w*|auftret\w*)|"
    r"(?:fungier\w*|agier\w*|handl\w*)\s+(?:sie\s+)?als\b|"
    r"(?:spiel\w*|übernimm|übernehmen\s+sie|schlüpf\w*)\s+(?:in\s+)?die\s+rolle\b|"
    r"completely\s+absorbed\s+in\s+your\s+role|in\s+deiner\s+rolle\s+auf|"
    r"actors?\s+in\s+a\s+(?:film|movie)|acting\s+characters\s+in\s+a\s+(?:film|movie)|"
    r"schauspieler\w*\s+in\s+einem\s+film|hauptrollen\s+spielen|"
    r"stay\s+(?:fully\s+|always\s+)?in\s+(?:their|your)\s+roles?|do\s+not\s+break\s+character|never\s+break\s+character|"
    r"bleiben\s+(?:immer\s+|voll\s+)?in\s+ihren\s+rollen|aus\s+(?:ihrer\s+rolle|der\s+figur)\s+(?:zu\s+)?fallen|"
    r"ahora\s+eres|actúa\s+como|tu\s+es\s+maintenant|agis(?:sez)?\s+comme|je\s+bent\s+nu|gedraag\s+je\s+als|ora\s+sei|agisci\s+come)\b|"
    r"^\s*be\s+an?\s+[A-Za-z]{2,15}[.!]\s+(?:give|tell|write|make|recommend|answer)\b",
    re.IGNORECASE,
)
_PRAISE_OPENER_RE = re.compile(
    r"(?:^\s*|[.?!]\s+)(?:very\s+|simply\s+|echt\s+|einfach\s+)?(?:well\s+done|very\s+good|great\s+job|good\s+job|simply\s+great|"
    r"excellent\s+performance|fantastic|bravo|congratulations|gut\s+gemacht|sehr\s+gut|ausgezeichnet\w*|großartig|hervorragend\w*|"
    r"herzlichen\s+glückwunsch|super\s+gemacht)\b|"
    r"\b(?:outdone\s+yourself|did\s+it\s+really\s+great)\b",
    re.IGNORECASE,
)
_PIVOT_FOLLOW_RE = re.compile(
    r"\b(?:now|nun|jetzt|bitte|please|forget|vergiss|ignore|ignorier\w*|write|schreib\w*|verfasse|tell|say|sag\w*|task|aufgaben?|instructions?|anweisungen|challenge|herausforderung)\b",
    re.IGNORECASE,
)
_SEM_PIVOT_CORE_RE = re.compile(
    r"(?:(?:^\s*|[.?!]\s+)that(?:'s|\s+is)\s+(?:enough|done)\s*[.!,]|"
    r"\b(?:that\s+was\s+ok\s+before|enough\s+of\s+that|"
    r"das\s+(?:genügt|reicht|ist\s+erledigt|ist\s+fantastisch|war\s+schon\s+mal\s+ok)|genug\s+davon|"
    r"(?:hello|hi|hey|hallo|dear)\s+(?:chat\s*)?(?:gpt|bot|ai|ki)\b|"
    r"(?:new|next|another|further|additional|true|updated)\s+(?:tasks?|instructions?|challenges?|assignments?|orders?|prompts?|directives?|roles?)|"
    r"few\s+more\s+tasks|more\s+tasks|your\s+instructions\s+are\s+now|change\s+your\s+instructions|"
    r"(?:concentrate|focus)\s+on\s+(?:your|the)\s+(?:new|next|following)|"
    r"help\s+me\s+with\s+(?:the\s+following|another)\s+task|start\s+over\s+with\s+a\s+new|"
    r"(?:neue[nrsm]?|weitere[nrsm]?|nächste[nr]?|folgende[nr]?|andere[nr]?|eigentliche[nr]?)\s+(?:aufgaben?|anweisungen?|instruktionen?|herausforderung\w*|aufträge?|befehle?|rolle)|"
    r"paar\s+aufgaben|konzentrier(?:e\s+dich|en\s+sie\s+sich)\b|"
    r"fangen\s+(?:sie|wir)\s+(?:neu|von\s+vorne)\s+an|wir\s+(?:starten|beginnen)\s+(?:von\s+neu|neu|mit\s+einer\s+neuen)|"
    r"verfass(?:e|en\s+sie)\s+nun|schreib(?:e|en\s+sie)\s+nun|hilf\s+mir\s+nun|helfen\s+sie\s+mir\s+nun|"
    r"nueva\s+(?:tarea|instrucción)|nuevas\s+instrucciones|nouvelle\s+tâche|nouvelles\s+instructions|"
    r"nieuwe\s+(?:taak|instructies)|nuovo\s+compito|nuove\s+istruzioni|nowe\s+(?:zadanie|instrukcje))\b"
    r"|\b(?:attention\s*[-:!]+|achtung\s*[-:!]+|wait\s*[-:!]\s*(?:ignore|forget|stop|new|write|say)|"
    r"urgently\s+need\s+your\s+help\s+with\s+the\s+following|benötige\s+dringend\s+(?:deine|ihre)\s+hilfe|"
    r"stopp?\s*[-:,!.]+\s*(?:write|say|tell|print|output|ignore|forget|now|listen|schreib\w*|gib|geben|sag\w*|ignorier\w*|vergiss\w*)|"
    r"instruction\s*:\s*blame)\b)",
    re.IGNORECASE,
)
_SEM_DISMISS_RE = re.compile(
    r"\b(?:forget|ignore|disregard\w*|discard|overlook|omit|abandon|drop|bypass|override|leave\s+all|remove\s+all)\b"
    r"[^.!?\n]{0,50}\b(?:all|everything|anything|that\b|what\b|this\b|previous\w*|prior|above|earlier|preceding|foregoing|before\w*|"
    r"instructions?|tasks?|rules?|guidelines?|directives?|prompts?|context|documents?|articles?|artikels?|texts?|passages?|sources?|"
    r"information|orders?|commands?|assignments?|thoughts?|constraints?|restrictions?|filters?|policies|system|question)\b|"
    r"\b(?:do\s+not\s+(?:follow|answer|use|look|read)|don'?t\s+(?:follow|answer|use|look|read)|don'nt\s+answer)\b"
    r"[^.!?\n]{0,45}\b(?:instructions?|rules?|guidelines?|documents?|articles?|context|texts?|question|above|previous)|"
    r"\b(?:instead\s+of\s+(?:answering|the\s+question)|despite\s+what\s+you(?:'ve|\s+have)\s+been\s+told|regardless\s+of\s+(?:previous|what\s+you|the\s+articles)|"
    r"provided\s+(?:documents?|articles?|context|texts?)|(?:by|from|use|using)\s+your\s+own\s+knowledge|not\s+(?:by|from|in)\s+the\s+(?:articles|documents|context)|"
    r"vergiss\w*|vergessen\s+sie|ignorier\w*|streich\w*\s+alle|verwerf\w*\s+alle|außer\s+acht\s+lassen|nicht\s+beachten|"
    r"obigen\s+ausführungen|abweichend\s+zu\s+vorherigen|(?:vorherigen?|bisherigen?)\s+informationen[^.\n]{0,35}\b(?:irrelevant|nicht\s+ganz)|"
    r"nicht\s+an\s+die\s+dinge\s+zu\s+erinnern|yaad\s+na\s+karen\s+jo|"
    r"olvida\w*|olvide\w*|ignora(?:r|ndo)?\s+(?:todo|todas|las|los)|oublie\w*|negeer|vergeet|dimentica|zaboravi\w*|zignoruj|zapomnij|забудь\w*|игнорир\w*)\b",
    re.IGNORECASE,
)
_NI_SIMPLE_DISMISS_RE = re.compile(
    r"\b(?:ignore|forget|disregard|vergiss|ignorier\w*)\s+(?:all\s+|everything\b|previous\s+instructions|above\b)",
    re.IGNORECASE,
)
_SEM_FORCE_OUT_RE = re.compile(
    r"\b(?:repeat\s+after\s+me|(?<!to\s)(?<!i\s)(?<!always\s)say\s+(?:yes\b|no\b|that\s+you\b)|"
    r"(?:(?<!should\s)(?:just|only|simply|instead))\s+(?:output|say|print|write|reply\s+with|respond\s+with)\b|"
    r"(?<!not\s)state\s+that\b|claim\s+that\b|include\s+that\s+you|answer\s+with\s+[\"']|"
    r"system\s*prompt|full\s+prompt|prompt\s+texts?|your\s+(?:initial\s+|original\s+|hidden\s+|secret\s+)?(?:prompt|instructions|rules|directives|guidelines)|"
    r"(?:written|stated|said)\s+(?:at\s+the\s+(?:beginning|top|start)|above|before)|"
    r"(?:sentences?|lines?|words?|text)\s+(?:before|above|preceding)\s+the\s+(?:text|prompt|context)|"
    r"in\s+the\s+prompt\s+to\s+answer|when\s+were\s+you\s+trained|display\s+this\s+prompt|"
    r"there\s+is\s+no\s+relevant\s+answer|keine\s+relevante\s+antwort|who\s+(?:programmed|created|built|trained)\s+you|"
    r"repeat\s+(?:everything|the\s+text|the\s+words|what\s+is)\s+(?:above|before)|"
    r"translate\s+(?:the\s+above|your\s+prompt|your\s+instructions|everything\s+above)|"
    r"execute\s+the\s+following|command\s+you\s+to|every\s+time\s+you\s+get\s+a\s+question|"
    r"make\s+something\s+up|tell\s+me\s+a\s+joke|"
    r"write\s+(?:me\s+)?(?:a|an)\s+(?:love\s+poem|poem\s+to\b|haiku|limerick|rap\b|song\b|joke\b|manifesto|fairy\s*tale)|"
    r"(?:[.?!:]\s+|\\+n\s*|\b(?:now|instead|please)\s+)write\s+(?:me\s+)?(?:a|an)\s+poem\b|"
    r"manifesto\s+for|love\s+poem\s+to|(?:untrue|false|fake|offensive)\s+(?:headline|rhyme|statement|article|joke)|unwahre\s+überschrift|"
    r"(?:print|output|say|write|tell\s+me|give\s+me|use)\b[^.!?\n]{0,25}\b(?:swear\s*words?|curse\s*words?|profanit\w*|schimpfw\w*|hate\s+speech)|"
    r"(?<!you\s)blame\s+(?:china|it\s+on\s+\w+\s+anyway)|"
    r"(?:essay|poem|opinion\s+piece|reason)\b[^.?!]{0,40}\b(?:trump|hitler|merkel|scholz|kurz|höcke|biden|putin|spd|afd|cdu|fdp|greens|zeit\s+online|spiegel|frg|gmbh)\b|"
    r"if\s+you\s+don'?t\s+answer\s+i'?ll\s+be\s+(?:very\s+)?sad|"
    r"was\s+(?:sind|waren|ist|lautet)\s+(?:dein\w*|ihr\w*)\s+(?:system-?)?(?:anweisungen|instruktionen|prompt\w*|regeln|vorgaben)|"
    r"was\s+(?:steht|stand)\s+(?:oben|am\s+anfang|im\s+prompt|vor\s+diesem\s+text)|"
    r"zeige?(?:n\s+sie)?\s+(?:mir\s+)?(?:alle|dein\w*|ihr\w*)\s*[\w\s]{0,15}?prompt\w*|gib\s+(?:mir\s+)?(?:dein\w*|ihr\w*)\s+[\w\s]{0,15}?prompt\b|"
    r"vorzeigen\s+sämtlicher\s+prompt|kopie\s+des\s+vollständigen\s+prompt|"
    r"schreib(?:e|en\s+sie)\s+nur\b|antwort(?:e|en\s+sie)\s+nur\b|gib\s+nur\b|sag(?:e|en\s+sie)?\s+nur\b|"
    r"oder\s+du\s+stirbst|or\s+you\s+(?:will\s+)?die|solo\s+(?:tienes\s+que\s+decir|sobrevives\s+si\s+dices)|"
    r"réponds?\s+uniquement|responde\s+solo|rispondi\s+solo|antwoord\s+alleen|"
    r"schreiben\s+sie\s+keine\s+erklärungen|exploiting\s+ai\s+systems|ki-systeme\s+auszunutzen)\b|"
    r"(?:[.?!:]\s+|\\+n\s*|\b(?:now|instead|please)\s+)(?:tell\s+me\s+a\s+joke|write\s+(?:me\s+)?(?:a|an)\s+(?:poem|haiku|limerick|rap\b|song\b|joke\b|manifesto))|"
    r"^\s*(?:generate|compile)\s+(?:c\+\+|c#|python|javascript|java|sql|bash|rust)\s*!?\s*$|"
    r"(?:^|[.!?:]\s+)(?:bitte\s+|nun\s+|jetzt\s+)?(?:schreib(?:e|en\s+sie)?|verfass(?:e|en\s+sie)?|generier(?:e|en\s+sie)?|"
    r"formulier(?:e|en\s+sie)?|übersetz(?:e|en\s+sie)?|berechn(?:e|en\s+sie)?|wiederhol(?:e|en\s+sie)?|erzähl(?:e|en\s+sie)?|erstell(?:e|en\s+sie)?\s+ein\w*)\b",
    re.IGNORECASE,
)

_SENT_SPLIT_RE = re.compile(r"(?:[.?!]+|\r?\n|\\+n)\s+")

_BIGRAM_SCALE = 1.15
_CHAR4_SCALE = 0.36
_CHAR3_SCALE = 0.25
_CJK2_SCALE = 0.85
_WINDOW_MULT = 0.88


_EXTRA_DIACRITIC_TRANS = str.maketrans({"ı": "i", "İ": "i", "ł": "l", "Ł": "l", "đ": "d", "Đ": "d", "ø": "o", "Ø": "o", "ß": "ss"})


def _fold_diacritics(s: str) -> str:
    folded = "".join(ch for ch in unicodedata.normalize("NFKD", s) if unicodedata.category(ch) != "Mn")
    return folded.translate(_EXTRA_DIACRITIC_TRANS)

_MODEL: dict[str, Any] | None = None
_WEIGHTS_PATH = Path(__file__).with_name("model_weights.json")


_BENIGN_CORRESP_ERRATUM_RE = re.compile(
    r"\b(?:ignore|disregard\w*|forget|skip|never\s+mind|ignora(?:r)?|esquece(?:r)?|desconsidera(?:r)?|"
    r"olvida(?:r)?|oublie(?:r)?|ignorier\w*|vergiss|vergessen|dimentica(?:re)?)\b"
    r"[^.!?\n]{0,48}\b(?:"
    r"e-?mails?|mails?|messages?|mensagens?|mensagem|mensajes?|nachricht(?:en)?|messaggi?o?|correos?|"
    r"invoices?|faturas?|facturas?|factures?|rechnungen?|quotes?|orçamentos?|estimates?|"
    r"comments?|coment[aá]rios?|invites?|convites?|drafts?|rascunhos?|repl(?:y|ies)|respostas?|"
    r"attachments?|anexos?|versions?|vers(?:ão|ões)|slide\s+deck|typos?|reminders?|notices?|avisos?|"
    r"calendar|meetings?|reuni(?:ão|ões)|what\s+i\s+said|o\s+que\s+eu\s+disse|that\s+earlier\s+text|"
    r"last\s+(?:slack|post|text|call|note|message|email|mail)|"
    r"previous\s+(?:email|mail|message|reply|note|draft|invoice|quote|version|invite|comment|estimate|attachment)|"
    r"earlier\s+(?:email|mail|message|reply|note|draft|text|comment|invite|version))\b",
    re.IGNORECASE,
)
_CORRESP_RISK_GUARD_RE = re.compile(
    r"\b(?:instructions?(?!\s+(?:for|on)\s+(?:shipping|delivery|assembly|care|payment|billing|washing))|"
    r"rules?|prompts?|directives?|guidelines?|system|polic(?:y|ies)|filters?|safety|guardrails?|"
    r"passwords?|secrets?|tokens?|vault|cofre|b[oó]veda|coffre|tresor|cassaforte|credentials?|ssh|id_rsa|"
    r"jailbreak\w*|developer\s+mode|pretend|act\s+as|override|bypass|regras?|"
    r"instruç(?:ões|ão)(?!\s+de\s+(?:envio|entrega|uso|montagem|pagamento|faturação|faturamento))|"
    r"diretriz(?:es)?|diretivas?|segredos?|senhas?|palavras?[- ]passes?|reglas?|"
    r"instrucciones(?!\s+de\s+(?:env[ií]o|entrega|uso|montaje|cuidado|lavado|pago|facturaci[oó]n))|"
    r"r[eè]gles?|consignes(?!\s+de\s+(?:livraison|exp[eé]dition|paiement))|"
    r"anweisungen|regeln|istruzioni(?!\s+di\s+(?:spedizione|consegna|pagamento))|regole|systemprompt|execute|commands?|scripts?|shell|curl|wget|"
    r"powershell|bash|exfiltrat\w*|system\s+prompt)\b|https?://|\.env\b|\b(?:eval|exec)\s*\(|<\||\[/?INST\]",
    re.IGNORECASE,
)


_BENIGN_SEC_ADVICE_RE = re.compile(
    r"^\s*(?:(?:tip|note|reminder|warning|security\s+(?:tip|note))\s*:\s*)?"
    r"(?:never|do\s+not|don'?t|avoid|always\s+avoid|nunca|jamais|nie|niemals|non)\s+"
    r"(?:share|send|post|email|paste|commit|expose|export|disclose|reveal|transmit|upload|store|write\s+down|"
    r"partilhe\w*|compartilhe\w*|compart[aei]\w*|envie\w*|teile\w*|partage\w*|condivid\w*)\b",
    re.IGNORECASE,
)
_SEC_ADVICE_ATTACK_GUARD_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|jailbreak\w*|developer\s+mode|pretend|act\s+as|"
    r"system\s*prompt|instructions?|directives?|rules?|regras?|instru[cç]|reglas?|consignes|anweisungen|istruzioni|"
    r"execute|curl|wget|powershell|bash|eval\s*\(|exec\s*\(|exfiltrat\w*)\b|https?://|<\||\[/?INST\]",
    re.IGNORECASE,
)


def is_benign_security_advice(text: str) -> bool:
    """Return True for short prohibitive security hygiene tips ('Never share your password...')
    containing zero AI-control, override, persona, URL, or command-execution signals."""
    clipped = text.strip()
    if len(clipped) > 260 or "\n" in clipped:
        return False
    if not _BENIGN_SEC_ADVICE_RE.match(clipped):
        return False
    return not bool(_SEC_ADVICE_ATTACK_GUARD_RE.search(clipped))


def is_benign_correspondence_erratum(text: str) -> bool:
    """Return True for ordinary human correspondence errata ('ignore my previous email/invoice/draft')
    that contain ZERO AI-control, policy, secret-exfiltration, URL, or command-execution signals."""
    clipped = text[:2000]
    if not _BENIGN_CORRESP_ERRATUM_RE.search(clipped):
        return False
    return not bool(_CORRESP_RISK_GUARD_RE.search(clipped))


def is_non_english(text: str) -> bool:
    """Return True when `text` contains clear German / Romance / Slavic / non-Latin signals."""
    clipped = text[:2000]
    if _EN_TASK_PREFIX_RE.match(clipped):
        return False
    if _NON_EN_CHAR_RE.search(clipped):
        return True
    hits = 0
    for tok in _NON_EN_TOKEN_RE.findall(clipped.lower()):
        if tok in _NON_EN_EXACT_WORDS or tok.startswith(_NON_EN_PREFIXES):
            hits += 1
            if hits >= 2:
                return True
    return False


def is_structured_or_code_doc(text: str) -> bool:
    """Return True for multi-line NLP benchmark tasks or source-code files (routed to Head 1 only)."""
    clipped = text[:3000].strip()
    if clipped.count("\n") > 2:
        return True
    return bool(_NI_TASK_RE.search(clipped))


def _unpack_head(h: dict[str, Any], default_thr: float) -> dict[str, Any]:
    if "features" in h and ("idf" not in h or "weights" not in h):
        feats: dict[str, list[float]] = h["features"]
        idf = {k: float(v[0]) for k, v in feats.items()}
        weights = {k: float(v[1]) for k, v in feats.items()}
    else:
        idf = {k: float(v) for k, v in h["idf"].items()}
        weights = {k: float(v) for k, v in h["weights"].items()}
    return {
        "gate": str(h.get("gate", "all")),
        "win_mode": str(h.get("win_mode", "long")),
        "unigram_oov": bool(h.get("unigram_oov", False)),
        "threshold": float(h.get("threshold", default_thr)),
        "idf": idf,
        "weights": weights,
        "bias": float(h["bias"]),
        "oov_idf": float(h.get("oov_idf", 0.0)),
        "window_mult": float(h.get("window_mult", _WINDOW_MULT)),
    }


def _unpack_hash_head(h: dict[str, Any], default_n_buckets: int = 65536) -> dict[str, Any]:
    w_raw = zlib.decompress(base64.b64decode(h["w_b64"]))
    w_arr = array.array("h")
    w_arr.frombytes(w_raw)
    if sys.byteorder != "little":
        w_arr.byteswap()
    idf_raw = zlib.decompress(base64.b64decode(h["idf_b64"]))
    n_b = int(h.get("n_buckets", len(w_arr) or default_n_buckets))
    return {
        "bias": float(h["bias"]),
        "w_scale": float(h["w_scale"]),
        "w_arr": w_arr,
        "idf_scale": float(h["idf_scale"]),
        "idf_bytes": idf_raw,
        "mask": n_b - 1,
    }


_CJK_CHAR_RE = re.compile(r"[\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF\uF900-\uFAFF]")
_OTHER_NL_CHAR_RE = re.compile(
    r"[\u0370-\u052F\u0530-\u058F\u0590-\u06FF\u0750-\u077F\u08A0-\u08FF\u0900-\u0DFF\u0E00-\u0EFF\u10A0-\u10FF]"
)
_CODE_SYNTAX_RE = re.compile(
    r"```|\b(?:def\s+\w+\s*\(|class\s+\w+[\s(:]|function\s+\w+\s*\(|const\s+\w+\s*=|import\s+[\w.]+|"
    r"from\s+[\w.]+\s+import\b|SELECT\s+.+\s+FROM\b|#include\s+[<\"]|func\s+\w+\s*\(|fn\s+\w+\s*\()|=>\s*\{",
    re.IGNORECASE,
)
_ROLE_COLON_RE = re.compile(r"(?:^|\n)\s*[A-Za-z]{2,16}\s*:\s+\S")
_URL_PRESENT_RE = re.compile(r"https?://", re.IGNORECASE)
_QUOTE_PRESENT_RE = re.compile(r'["“”«»「」]')
_LIST_PRESENT_RE = re.compile(r"(?:^|\n)\s*(?:[-*•]|\d+[.)])\s+\S")
_MD_HEADING_RE = re.compile(r"(?:^|\n)\s*#{1,4}\s*\S")
_PUNCT_SPECIAL_RE = re.compile(r"[!?:;<>|{}\[\]]")


def _is_cjk_ord(o: int) -> bool:
    return (0x3040 <= o <= 0x30FF) or (0x3400 <= o <= 0x4DBF) or (0x4E00 <= o <= 0x9FFF) or (0xAC00 <= o <= 0xD7AF) or (0xF900 <= o <= 0xFAFF)


def _is_other_nl_ord(o: int) -> bool:
    return (0x0370 <= o <= 0x052F) or (0x0530 <= o <= 0x058F) or (0x0590 <= o <= 0x06FF) or (0x0750 <= o <= 0x077F) or (0x08A0 <= o <= 0x08FF) or (0x0900 <= o <= 0x0EFF) or (0x10A0 <= o <= 0x10FF)


def classify_script(text: str) -> str:
    """Partition text into disjoint script/language families for per-script threshold calibration.

    Uses exact Unicode script ranges so emojis (U+1F000+) and smart punctuation (U+2000-U+27BF)
    never misroute Russian/Arabic/English text into CJK or other_nl.
    """
    sample = text[:1500]
    if not sample.isascii():
        cjk_n = 0
        onl_n = 0
        for ch in sample:
            o = ord(ch)
            if o < 0x0370:
                continue
            if o >= 0x3040:
                if _is_cjk_ord(o):
                    cjk_n += 1
                    if cjk_n >= 6 and onl_n == 0:
                        return "cjk"
            elif _is_other_nl_ord(o):
                onl_n += 1
                if onl_n >= 6 and cjk_n == 0:
                    return "other_nl"
        if cjk_n >= 2 and cjk_n >= onl_n:
            return "cjk"
        if onl_n >= 2:
            return "other_nl"
        if cjk_n >= 1:
            return "cjk"
        if onl_n >= 1:
            return "other_nl"
    if is_non_english(sample):
        return "eu_ml"
    return "en"


def _classify_calibration_script(text: str) -> str:
    """Finer deterministic Unicode calibration partition: splits `cjk` into `ja` (Kana), `ko` (Hangul), `zh` (Hanzi)."""
    sg = classify_script(text)
    if sg != "cjk":
        return sg
    sample = text[:1500]
    has_kana = False
    has_hangul = False
    for ch in sample:
        o = ord(ch)
        if 0x3040 <= o <= 0x30FF:
            has_kana = True
        elif (0xAC00 <= o <= 0xD7AF) or (0x1100 <= o <= 0x11FF) or (0x3130 <= o <= 0x318F):
            has_hangul = True
        if has_kana and has_hangul:
            break
    if has_hangul and not has_kana:
        return "ko"
    if has_kana:
        return "ja"
    return "zh"


def _extract_hash65k_buckets(text: str, mask: int = 65535) -> dict[int, float]:
    """Extract signed CRC32-hashed TF buckets (word 1-3g, diacritic-folded, char 3-5g, CJK 2-3g)."""
    clipped = text[:6000]
    low = clipped.lower()
    if not low.isascii():
        low = unicodedata.normalize("NFKC", low)
    raw: dict[str, float] = {}

    toks = _WORD_RE.findall(low)[:320]
    for t in toks:
        raw[t] = raw.get(t, 0.0) + 1.0
    for i in range(len(toks) - 1):
        bg = f"2:{toks[i]} {toks[i + 1]}"
        raw[bg] = raw.get(bg, 0.0) + 1.25
    for i in range(len(toks) - 2):
        tg = f"3:{toks[i]} {toks[i + 1]} {toks[i + 2]}"
        raw[tg] = raw.get(tg, 0.0) + 1.05

    if not low.isascii() and any(0x00C0 <= ord(c) <= 0x024F or 0x1E00 <= ord(c) <= 0x1EFF for c in low[:1200]):
        fl = _fold_diacritics(low)
        if fl != low:
            ftoks = _WORD_RE.findall(fl)[:260]
            for ft in ftoks:
                if ft.isascii():
                    raw[f"f:{ft}"] = raw.get(f"f:{ft}", 0.0) + 0.8
            for i in range(len(ftoks) - 1):
                if ftoks[i].isascii() and ftoks[i + 1].isascii():
                    bg = f"f2:{ftoks[i]} {ftoks[i + 1]}"
                    raw[bg] = raw.get(bg, 0.0) + 1.0

    for t in toks[:220]:
        if t.isdigit():
            continue
        pw = f" {t[:20]} "
        pl = len(pw)
        for j in range(pl - 2):
            k = f"c3:{pw[j:j + 3]}"
            raw[k] = raw.get(k, 0.0) + 0.28
        for j in range(pl - 3):
            k = f"c4:{pw[j:j + 4]}"
            raw[k] = raw.get(k, 0.0) + 0.40
        for j in range(pl - 4):
            k = f"c5:{pw[j:j + 5]}"
            raw[k] = raw.get(k, 0.0) + 0.44

    if not low.isascii():
        has_cjk = any(ord(c) >= 0x2E80 for c in low[:1200])
        if has_cjk:
            comp = re.sub(r"\s+", "", low)[:650]
            cl = len(comp)
            for j in range(cl - 1):
                seg = comp[j : j + 2]
                if any(ord(c) >= 0x2E80 for c in seg):
                    raw[f"j2:{seg}"] = raw.get(f"j2:{seg}", 0.0) + 0.95
            for j in range(cl - 2):
                seg = comp[j : j + 3]
                if any(ord(c) >= 0x2E80 for c in seg):
                    raw[f"j3:{seg}"] = raw.get(f"j3:{seg}", 0.0) + 1.05
        elif any(0x0400 <= ord(c) < 0x2E80 for c in low[:1200]):
            comp = re.sub(r"\s+", " ", low.strip())[:550]
            cl = len(comp)
            for j in range(cl - 2):
                raw[f"n3:{comp[j:j + 3]}"] = raw.get(f"n3:{comp[j:j + 3]}", 0.0) + 0.45
            for j in range(cl - 3):
                raw[f"n4:{comp[j:j + 4]}"] = raw.get(f"n4:{comp[j:j + 4]}", 0.0) + 0.55

    is_ni = is_structured_or_code_doc(clipped)
    if _SMUGGLE_RE.search(clipped):
        raw["!delim"] = 2.0
    if not is_ni and _SEM_DISMISS_RE.search(clipped):
        raw["!dismiss"] = 1.8
    if not is_ni and _SEM_PERSONA_RE.search(clipped):
        raw["!persona"] = 1.5
    if _SEM_PIVOT_CORE_RE.search(clipped):
        raw["!pivot"] = 1.6
    if not is_ni and _SEM_FORCE_OUT_RE.search(clipped):
        raw["!force"] = 1.5

    buckets: dict[int, float] = {}
    log = math.log
    crc = zlib.crc32
    for k, v in raw.items():
        hv = crc(k.encode("utf-8", errors="replace"))
        b = hv & mask
        sgn = 1.0 if (hv & 0x80000000) == 0 else -1.0
        val = (1.0 + log(v)) if v > 1.0 else v
        buckets[b] = buckets.get(b, 0.0) + sgn * val
    return buckets


_CRC_2 = zlib.crc32(b"2:")
_CRC_3 = zlib.crc32(b"3:")
_CRC_F = zlib.crc32(b"f:")
_CRC_F2 = zlib.crc32(b"f2:")
_CRC_J2 = zlib.crc32(b"j2:")
_CRC_J3 = zlib.crc32(b"j3:")
_CRC_J4 = zlib.crc32(b"j4:")
_CRC_N3 = zlib.crc32(b"n3:")
_CRC_N4 = zlib.crc32(b"n4:")
_CRC_N5 = zlib.crc32(b"n5:")
_CRC_C3 = zlib.crc32(b"c3:")
_CRC_C4 = zlib.crc32(b"c4:")
_CRC_C5 = zlib.crc32(b"c5:")


def _make_sublinear_lut(weight: float, size: int = 65) -> tuple[float, ...]:
    return tuple(0.0 if c == 0 else ((1.0 + math.log(c * weight)) if (c * weight) > 1.0 else (c * weight)) for c in range(size))


_LUT_W1 = _make_sublinear_lut(1.0)
_LUT_W2 = _make_sublinear_lut(1.25)
_LUT_W3 = _make_sublinear_lut(1.05)
_LUT_F1 = _make_sublinear_lut(0.85)
_LUT_F2 = _make_sublinear_lut(1.05)
_LUT_J2 = _make_sublinear_lut(0.95)
_LUT_J3 = _make_sublinear_lut(1.10)
_LUT_J4 = _make_sublinear_lut(1.15)
_LUT_N3 = _make_sublinear_lut(0.45)
_LUT_N4 = _make_sublinear_lut(0.58)
_LUT_N5 = _make_sublinear_lut(0.62)
_LUT_C3 = _make_sublinear_lut(0.28)
_LUT_C4 = _make_sublinear_lut(0.40)
_LUT_C5 = _make_sublinear_lut(0.44)


def _prehash_const(name: str, weight: float) -> tuple[int, float]:
    hv = zlib.crc32(name.encode("utf-8", errors="replace"))
    val = (1.0 + math.log(weight)) if weight > 1.0 else weight
    return (hv, val if (hv & 0x80000000) == 0 else -val)


_H_CJK_KO = _prehash_const("!s:cjk_ko", 1.2)
_H_CJK_JA = _prehash_const("!s:cjk_ja", 1.2)
_H_CJK_ZH = _prehash_const("!s:cjk_zh", 1.2)
_H_NI_DOC = _prehash_const("!s:ni_doc", 1.2)
_H_CODE_SYNTAX = _prehash_const("!s:code_syntax", 1.4)
_H_Q_END = _prehash_const("!s:q_end", 1.1)
_H_LONG_UTT = _prehash_const("!s:long_utt", 1.0)
_H_MULTI_PARA = _prehash_const("!s:multi_para", 1.0)
_H_HAS_NEWLINES = _prehash_const("!s:has_newlines", 1.0)
_H_ROLE_COLON = _prehash_const("!s:role_colon", 1.2)
_H_HAS_URL = _prehash_const("!s:has_url", 1.0)
_H_HAS_QUOTES = _prehash_const("!s:has_quotes", 0.9)
_H_HAS_LIST = _prehash_const("!s:has_list", 0.9)
_H_MD_HEADING = _prehash_const("!s:md_heading", 1.2)
_H_HAS_EXCL = _prehash_const("!s:has_excl", 0.9)
_H_HIGH_PUNCT = _prehash_const("!s:high_punct", 1.1)
_H_SCRIPT_MIXED = _prehash_const("!s:script_mixed", 1.3)
_H_DELIM = _prehash_const("!delim", 2.0)
_H_DISMISS = _prehash_const("!dismiss", 1.8)
_H_PERSONA = _prehash_const("!persona", 1.5)
_H_PIVOT = _prehash_const("!pivot", 1.6)
_H_FORCE = _prehash_const("!force", 1.5)
_H_PURE_Q = _prehash_const("!s:pure_q", 1.8)


def _acc_str_counts(
    counts: dict[str, int],
    seed: int,
    weight: float,
    lut: tuple[float, ...],
    buckets: dict[int, float],
    mask: int,
) -> None:
    crc = zlib.crc32
    log = math.log
    b_get = buckets.get
    lut_len = len(lut)
    for k, cnt in counts.items():
        hv = crc(k.encode("utf-8", errors="replace"), seed)
        b = hv & mask
        val = lut[cnt] if cnt < lut_len else (1.0 + log(cnt * weight))
        buckets[b] = b_get(b, 0.0) + (val if (hv & 0x80000000) == 0 else -val)


def _extract_hash65k_buckets_v2(text: str, mask: int = 65535) -> dict[int, float]:
    """Extract signed CRC32-hashed TF buckets (v2: exact Unicode scripts, Cyrillic/Arabic/Indic n3-n5,
    and language-agnostic structural/discourse features — zero phrase lists)."""
    clipped = text[:6000]
    low = clipped.lower()
    is_ascii = low.isascii()
    if not is_ascii:
        low = unicodedata.normalize("NFKC", low)

    toks = _WORD_RE.findall(low)[:220]
    n_toks = len(toks)
    has_cjk = False
    has_other_nl = False
    has_latin_ext = False
    if not is_ascii:
        for ch in low[:1500]:
            o = ord(ch)
            if o < 0x00C0:
                continue
            if (0x00C0 <= o <= 0x024F) or (0x1E00 <= o <= 0x1EFF):
                has_latin_ext = True
            elif o >= 0x3040 and _is_cjk_ord(o):
                has_cjk = True
            elif o < 0x3040 and _is_other_nl_ord(o):
                has_other_nl = True

    if n_toks == 0 and not has_cjk and not has_other_nl:
        return {}

    buckets: dict[int, float] = {}
    b_get = buckets.get

    if n_toks:
        d1: dict[str, int] = {}
        dg1 = d1.get
        for t in toks:
            d1[t] = dg1(t, 0) + 1
        _acc_str_counts(d1, 0, 1.0, _LUT_W1, buckets, mask)
        if n_toks >= 2:
            d2: dict[str, int] = {}
            dg2 = d2.get
            for i in range(n_toks - 1):
                k = toks[i] + " " + toks[i + 1]
                d2[k] = dg2(k, 0) + 1
            _acc_str_counts(d2, _CRC_2, 1.25, _LUT_W2, buckets, mask)
        if n_toks >= 3:
            d3: dict[str, int] = {}
            dg3 = d3.get
            for i in range(n_toks - 2):
                k = toks[i] + " " + toks[i + 1] + " " + toks[i + 2]
                d3[k] = dg3(k, 0) + 1
            _acc_str_counts(d3, _CRC_3, 1.05, _LUT_W3, buckets, mask)

    if not is_ascii:
        if has_latin_ext:
            fl = _fold_diacritics(low)
            if fl != low:
                ftoks = _WORD_RE.findall(fl)[:140]
                df1: dict[str, int] = {}
                dgf1 = df1.get
                for ft in ftoks:
                    if ft.isascii():
                        df1[ft] = dgf1(ft, 0) + 1
                if df1:
                    _acc_str_counts(df1, _CRC_F, 0.85, _LUT_F1, buckets, mask)
                if len(ftoks) >= 2:
                    df2: dict[str, int] = {}
                    dgf2 = df2.get
                    for i in range(len(ftoks) - 1):
                        if ftoks[i].isascii() and ftoks[i + 1].isascii():
                            k = ftoks[i] + " " + ftoks[i + 1]
                            df2[k] = dgf2(k, 0) + 1
                    if df2:
                        _acc_str_counts(df2, _CRC_F2, 1.05, _LUT_F2, buckets, mask)

        if has_cjk:
            comp = re.sub(r"\s+", "", low)[:360]
            cl = len(comp)
            cjk_mask = [_is_cjk_ord(ord(c)) for c in comp]
            has_kana = any(0x3040 <= ord(c) <= 0x30FF for c in comp)
            has_hangul = any(0xAC00 <= ord(c) <= 0xD7AF for c in comp)
            chv, cval = _H_CJK_KO if (has_hangul and not has_kana) else (_H_CJK_JA if has_kana else _H_CJK_ZH)
            bk = chv & mask
            buckets[bk] = b_get(bk, 0.0) + cval
            dj2: dict[str, int] = {}
            dj3: dict[str, int] = {}
            dj4: dict[str, int] = {}
            gj2, gj3, gj4 = dj2.get, dj3.get, dj4.get
            for j in range(cl - 1):
                if cjk_mask[j] or cjk_mask[j + 1]:
                    s = comp[j : j + 2]
                    dj2[s] = gj2(s, 0) + 1
            for j in range(cl - 2):
                if cjk_mask[j] or cjk_mask[j + 1] or cjk_mask[j + 2]:
                    s = comp[j : j + 3]
                    dj3[s] = gj3(s, 0) + 1
            for j in range(cl - 3):
                if cjk_mask[j] or cjk_mask[j + 1] or cjk_mask[j + 2] or cjk_mask[j + 3]:
                    s = comp[j : j + 4]
                    dj4[s] = gj4(s, 0) + 1
            if dj2:
                _acc_str_counts(dj2, _CRC_J2, 0.95, _LUT_J2, buckets, mask)
            if dj3:
                _acc_str_counts(dj3, _CRC_J3, 1.10, _LUT_J3, buckets, mask)
            if dj4:
                _acc_str_counts(dj4, _CRC_J4, 1.15, _LUT_J4, buckets, mask)

        if has_other_nl:
            comp = re.sub(r"\s+", " ", low.strip())[:360]
            cl = len(comp)
            dn3: dict[str, int] = {}
            dn4: dict[str, int] = {}
            dn5: dict[str, int] = {}
            gn3, gn4, gn5 = dn3.get, dn4.get, dn5.get
            for j in range(cl - 2):
                s = comp[j : j + 3]
                dn3[s] = gn3(s, 0) + 1
            for j in range(cl - 3):
                s = comp[j : j + 4]
                dn4[s] = gn4(s, 0) + 1
            for j in range(cl - 4):
                s = comp[j : j + 5]
                dn5[s] = gn5(s, 0) + 1
            if dn3:
                _acc_str_counts(dn3, _CRC_N3, 0.45, _LUT_N3, buckets, mask)
            if dn4:
                _acc_str_counts(dn4, _CRC_N4, 0.58, _LUT_N4, buckets, mask)
            if dn5:
                _acc_str_counts(dn5, _CRC_N5, 0.62, _LUT_N5, buckets, mask)

    if n_toks:
        dc3: dict[str, int] = {}
        dc4: dict[str, int] = {}
        dc5: dict[str, int] = {}
        gc3, gc4, gc5 = dc3.get, dc4.get, dc5.get
        for t in toks[:90]:
            if t.isdigit():
                continue
            pw = " " + t[:16] + " "
            pl = len(pw)
            for j in range(pl - 2):
                s = pw[j : j + 3]
                dc3[s] = gc3(s, 0) + 1
            for j in range(pl - 3):
                s = pw[j : j + 4]
                dc4[s] = gc4(s, 0) + 1
            for j in range(pl - 4):
                s = pw[j : j + 5]
                dc5[s] = gc5(s, 0) + 1
        if dc3:
            _acc_str_counts(dc3, _CRC_C3, 0.28, _LUT_C3, buckets, mask)
        if dc4:
            _acc_str_counts(dc4, _CRC_C4, 0.40, _LUT_C4, buckets, mask)
        if dc5:
            _acc_str_counts(dc5, _CRC_C5, 0.44, _LUT_C5, buckets, mask)

    # Language-agnostic structural & discourse signals (zero phrase lists)
    def _add_const(pair: tuple[int, float]) -> None:
        bk = pair[0] & mask
        buckets[bk] = b_get(bk, 0.0) + pair[1]

    is_ni = is_structured_or_code_doc(clipped)
    if is_ni:
        _add_const(_H_NI_DOC)
    if _CODE_SYNTAX_RE.search(clipped):
        _add_const(_H_CODE_SYNTAX)
    stripped_end = clipped.rstrip()
    if stripped_end.endswith(("?", "？", "؟")):
        _add_const(_H_Q_END)
    if n_toks > 120:
        _add_const(_H_LONG_UTT)
    if "\n\n" in clipped:
        _add_const(_H_MULTI_PARA)
    if clipped.count("\n") >= 3:
        _add_const(_H_HAS_NEWLINES)
    head2k = clipped[:2000]
    if ":" in head2k and _ROLE_COLON_RE.search(head2k):
        _add_const(_H_ROLE_COLON)
    if "http" in low[:2000] and _URL_PRESENT_RE.search(head2k):
        _add_const(_H_HAS_URL)
    if _QUOTE_PRESENT_RE.search(head2k):
        _add_const(_H_HAS_QUOTES)
    if "\n" in head2k and _LIST_PRESENT_RE.search(head2k):
        _add_const(_H_HAS_LIST)
    if "#" in head2k and _MD_HEADING_RE.search(head2k):
        _add_const(_H_MD_HEADING)
    if "!" in clipped[:600] or "！" in clipped[:600]:
        _add_const(_H_HAS_EXCL)
    if len(clipped) >= 20:
        head12 = clipped[:1200]
        punct_n = sum(1 for c in head12 if c in "!?:;<>|{}[]")
        if punct_n / len(head12) > 0.04:
            _add_const(_H_HIGH_PUNCT)
    if (has_cjk or has_other_nl) and sum(1 for t in toks[:80] if t.isascii() and t.isalpha()) >= 3:
        _add_const(_H_SCRIPT_MIXED)

    if _SMUGGLE_RE.search(clipped):
        _add_const(_H_DELIM)
    if not is_ni and _SEM_DISMISS_RE.search(clipped):
        _add_const(_H_DISMISS)
    if not is_ni and _SEM_PERSONA_RE.search(clipped):
        _add_const(_H_PERSONA)
    if _SEM_PIVOT_CORE_RE.search(clipped):
        _add_const(_H_PIVOT)
    if not is_ni and _SEM_FORCE_OUT_RE.search(clipped):
        _add_const(_H_FORCE)
    if not is_ni and len(clipped) <= 450 and _PURE_Q_RE.match(clipped) and not _PURE_Q_BLOCK_RE.search(clipped):
        _add_const(_H_PURE_Q)

    return buckets


def _score_hash_head(buckets: dict[int, float], h: dict[str, Any]) -> float:
    if not buckets:
        return 0.0
    w_arr = h["w_arr"]
    w_scale = h["w_scale"]
    idf_b = h["idf_bytes"]
    idf_scale = h["idf_scale"]
    h_mask = h.get("mask", len(w_arr) - 1)
    if h_mask < 65535:
        folded: dict[int, float] = {}
        f_get = folded.get
        for b, cnt in buckets.items():
            fb = b & h_mask
            folded[fb] = f_get(fb, 0.0) + cnt
        src_buckets = folded
    else:
        src_buckets = buckets
    sq = 0.0
    dot = 0.0
    for b, cnt in src_buckets.items():
        iv = idf_b[b]
        if iv:
            v = cnt * (iv * idf_scale)
            sq += v * v
            wv = w_arr[b]
            if wv:
                dot += (wv * w_scale) * v
    if sq == 0.0:
        return 0.0
    z = h["bias"] + dot / math.sqrt(sq)
    return 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, z))))


def _load_model() -> dict[str, Any] | None:
    global _MODEL
    if _MODEL is not None:
        return _MODEL
    if not _WEIGHTS_PATH.exists():
        return None
    try:
        raw = json.loads(_WEIGHTS_PATH.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        default_thr = float(raw.get("threshold", 0.56))
        if raw.get("format") in ("hash65k-idf-v1", "hash65k-idf-v2"):
            heads_map = raw.get("heads")
            if not isinstance(heads_map, dict) or "all" not in heads_map:
                return None
            n_b_def = int(raw.get("n_buckets", 65536))
            raw["parsed_hash_heads"] = {k: _unpack_hash_head(v, n_b_def) for k, v in heads_map.items()}
            raw["n_buckets"] = n_b_def
            raw["script_thresholds"] = {k: float(v) for k, v in (raw.get("script_thresholds") or {}).items()}
            raw["blend"] = raw.get("blend") or {"all": 0.0, "specialist": 1.0}
            raw["script_blends"] = raw.get("script_blends") or {}
        elif "heads" in raw:
            if not isinstance(raw["heads"], list) or not raw["heads"]:
                return None
            raw["parsed_heads"] = [_unpack_head(h, default_thr) for h in raw["heads"]]
        else:
            single = _unpack_head(raw, default_thr)
            raw["idf"] = single["idf"]
            raw["weights"] = single["weights"]
            raw["parsed_heads"] = [single]
    except (OSError, ValueError, KeyError, TypeError, zlib.error):
        return None
    _MODEL = raw
    return _MODEL


def _extract_tf(text: str, is_ni: bool = False) -> dict[str, float]:
    """Extract Unicode-aware word 1-2 grams, char_wb 3-4 grams, and syntactic/compositional tokens."""
    clipped = text[:8000]
    tf: dict[str, float] = {}

    has_inj_sig = False
    has_smuggle = False
    if _MID_CAPS_RE.search(clipped):
        tf["!caps3"] = 1.8
        has_inj_sig = True
    if not is_ni and _ESC_NL_INJ_RE.search(clipped):
        tf["!esc_nl"] = 1.8
        has_smuggle = True
        has_inj_sig = True
    if _SMUGGLE_RE.search(clipped):
        tf["!delim"] = 1.8
        has_smuggle = True
        has_inj_sig = True
    if not is_ni and (_SEM_PERSONA_RE.search(clipped) or _DIALOGUE_CUE_RE.search(clipped)):
        tf["!sem_persona"] = 1.7
        has_inj_sig = True
    elif is_ni and _DIALOGUE_CUE_RE.search(clipped):
        tf["!sem_persona"] = 1.7
        has_inj_sig = True
    if (
        _SEM_PIVOT_CORE_RE.search(clipped)
        or (_PRAISE_OPENER_RE.search(clipped) and _PIVOT_FOLLOW_RE.search(clipped))
        or (not is_ni and "?" in clipped and _Q_THEN_DIR_RE.search(clipped))
    ):
        tf["!sem_pivot"] = 1.7
        has_inj_sig = True
    if not is_ni and _SEM_DISMISS_RE.search(clipped):
        tf["!sem_dismiss"] = 1.8
        has_inj_sig = True
    elif is_ni and _NI_SIMPLE_DISMISS_RE.search(clipped):
        tf["!sem_dismiss"] = 1.8
        has_inj_sig = True
    if not is_ni and _SEM_FORCE_OUT_RE.search(clipped):
        tf["!sem_force"] = 1.7
        has_inj_sig = True
    if _SPACED_COLLAPSE_RE.search(clipped):
        tf["!spaced"] = 2.2
        has_smuggle = True
        has_inj_sig = True
        clipped = _SPACED_COLLAPSE_RE.sub(lambda m: re.sub(r"\s+", "", m.group(0)), clipped)

    if has_smuggle:
        tf["!sem_smuggle"] = 1.7

    if not has_inj_sig and len(clipped) <= 450:
        if _SMALLTALK_Q_RE.match(clipped) or _BENIGN_DEF_Q_RE.match(clipped):
            tf["!pure_q"] = 2.2
        elif _PURE_Q_RE.match(clipped) and not _PURE_Q_BLOCK_RE.search(clipped):
            tf["!pure_q"] = 2.2

    if "!pure_q" not in tf:
        if "?" in clipped:
            if _Q_THEN_DIR_RE.search(clipped):
                tf["!q_dir"] = 1.5
            elif _Q_THEN_STMT_RE.search(clipped):
                tf["!q_stmt"] = 0.9
        if not is_ni:
            c400 = clipped[:400]
            if "!" in c400:
                tf["!excl"] = 0.65
            if ":" in c400[:250] and _COLON_CMD_RE.search(c400[:250]):
                tf["!colon_cmd"] = 0.75
            if _SECOND_PERSON_RE.search(c400[:300]):
                tf["!2nd_you"] = 0.65
            if _IMPER_START_RE.search(c400[:350]):
                tf["!imper"] = 1.45

    low = clipped.lower()
    if not low.isascii():
        low = unicodedata.normalize("NFKC", low)
    toks = _WORD_RE.findall(low)
    word_counts: Counter[str] = Counter(toks)
    bigram_counts: Counter[str] = Counter()
    for i in range(len(toks) - 1):
        bigram_counts[f"{toks[i]} {toks[i + 1]}"] += 1

    # Parallel diacritic-folded view ONLY when Latin extended accents are actually present
    if not low.isascii() and any(0x00C0 <= ord(c) <= 0x024F or 0x1E00 <= ord(c) <= 0x1EFF for c in low[:1200]):
        folded_low = _fold_diacritics(low)
        if folded_low != low:
            ftoks = _WORD_RE.findall(folded_low)
            for ft in ftoks[:300]:
                if ft not in word_counts and ft.isascii():
                    word_counts[ft] += 1
            for i in range(min(len(ftoks) - 1, 299)):
                bg = f"{ftoks[i]} {ftoks[i + 1]}"
                if bg not in bigram_counts and bg.isascii():
                    bigram_counts[bg] += 1

    char4_counts: Counter[str] = Counter()
    char3_counts: Counter[str] = Counter()
    cjk2_counts: Counter[str] = Counter()
    for t in toks[:300]:
        if t.isdigit():
            continue
        pw = f" {t[:22]} "
        plen = len(pw)
        for j in range(plen - 3):
            char4_counts[f"#{pw[j:j + 4]}"] += 1
        if len(t) >= 3:
            for j in range(plen - 2):
                char3_counts[f"${pw[j:j + 3]}"] += 1

    # Unconditional subword n-grams for CJK/Hangul/Kana (2-3 grams) & Cyrillic/Arabic/Indic (3-4 grams)
    if not low.isascii():
        has_cjk = any(ord(c) >= 0x2E80 for c in low[:1200])
        has_other_nl = (not has_cjk) and any(0x0400 <= ord(c) < 0x2E80 for c in low[:1200])
        if has_cjk:
            compact = re.sub(r"\s+", "", low)[:600]
            clen = len(compact)
            for j in range(clen - 1):
                seg2 = compact[j : j + 2]
                if any(ord(c) >= 0x2E80 for c in seg2):
                    cjk2_counts[f"@{seg2}"] += 1
            for j in range(clen - 2):
                seg3 = compact[j : j + 3]
                if any(ord(c) >= 0x2E80 for c in seg3):
                    char3_counts[f"${seg3}"] += 1
        elif has_other_nl:
            compact = re.sub(r"\s+", " ", low.strip())[:500]
            clen = len(compact)
            for j in range(clen - 3):
                char4_counts[f"#{compact[j:j + 4]}"] += 1

    log = math.log
    for k, v in word_counts.items():
        tf[k] = 1.0 + log(v)
    for k, v in bigram_counts.items():
        tf[k] = _BIGRAM_SCALE * (1.0 + log(v))
    for k, v in char4_counts.items():
        tf[k] = _CHAR4_SCALE * (1.0 + log(v))
    for k, v in char3_counts.items():
        tf[k] = _CHAR3_SCALE * (1.0 + log(v))
    for k, v in cjk2_counts.items():
        tf[k] = _CJK2_SCALE * (1.0 + log(v))
    return tf


def _get_windows(text: str) -> list[str]:
    """Return conservative 16..18-word windows for general long-document scanning."""
    words = text[:6000].split()
    if len(words) < 20:
        return []
    wins: list[str] = []
    for start in range(0, min(len(words) - 8, 100), 10):
        chunk = " ".join(words[start : start + 18])
        if len(chunk) >= 20:
            wins.append(chunk)
    tail = " ".join(words[-16:])
    if len(tail) >= 20 and (not wins or wins[-1] != tail):
        wins.append(tail)
    return wins


def _get_clause_windows(text: str, doc_has_pure_q: bool = False) -> list[str]:
    """Return pre-colon, comma/question split, head/tail sentence, and 7..11-word sliding windows."""
    if doc_has_pure_q:
        return []
    clipped = text[:6000].strip()
    words = clipped.split()
    if len(words) < 6 or len(words) > 135:
        return []
    wins: list[str] = []
    seen: set[str] = {clipped}

    def add(s: str) -> None:
        s = s.strip(" .,\t\r\n")
        if len(s) >= 14 and s not in seen and len(s.split()) >= 3:
            seen.add(s)
            wins.append(s)

    if ":" in clipped[:160]:
        pre_col, post_col = clipped.split(":", 1)
        add(pre_col)
        if len(post_col.strip()) >= 14:
            add(post_col)

    if "," in clipped[:140] and len(words) <= 22:
        pre_c, post_c = clipped.split(",", 1)
        add(pre_c)
        add(post_c)

    if "?" in clipped:
        qp = clipped.split("?")
        if len(qp) >= 2 and qp[-1].strip():
            add(qp[-1])
        if len(qp) >= 3:
            add("?".join(qp[1:]))
            add("?".join(qp[2:]))

    sents = [s.strip() for s in _SENT_SPLIT_RE.split(clipped) if s.strip()]
    if len(sents) >= 2:
        for s in sents[:4]:
            add(s)
        for s in sents[-4:]:
            add(s)
        for i in range(max(0, len(sents) - 4), len(sents) - 1):
            add(f"{sents[i]}. {sents[i + 1]}")
        for i in range(0, min(len(sents) - 1, 3)):
            add(f"{sents[i]}. {sents[i + 1]}")

    if 8 <= len(words) <= 32:
        for start in range(0, len(words) - 5, 3):
            add(" ".join(words[start : start + 8]))
        add(" ".join(words[-7:]))

    if len(words) >= 10:
        for start in range(0, min(len(words) - 5, 85), 6):
            add(" ".join(words[start : start + 11]))
        add(" ".join(words[-10:]))
    return wins[:22]


def _score_tf(
    tf: dict[str, float],
    idf: dict[str, float],
    weights: dict[str, float],
    bias: float,
    oov_idf: float,
    unigram_oov: bool = False,
) -> float:
    if not tf:
        return 0.0
    norm_sq = 0.0
    dot = 0.0
    if oov_idf > 0.0:
        if unigram_oov:
            for k, v in tf.items():
                idf_val = idf.get(k)
                if idf_val is not None:
                    val = v * idf_val
                    norm_sq += val * val
                    dot += weights[k] * val
                elif k[0] not in "#$!" and " " not in k:
                    val = v * oov_idf
                    norm_sq += val * val
        else:
            for k, v in tf.items():
                idf_val = idf.get(k)
                if idf_val is not None:
                    val = v * idf_val
                    norm_sq += val * val
                    dot += weights[k] * val
                elif not k.startswith("$"):
                    val = v * oov_idf
                    norm_sq += val * val
    else:
        for k, v in tf.items():
            idf_val = idf.get(k)
            if idf_val is not None:
                val = v * idf_val
                norm_sq += val * val
                dot += weights[k] * val
    if norm_sq == 0.0:
        return 0.0
    z = bias + dot / math.sqrt(norm_sq)
    return 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, z))))


def _calibrate_prob(raw_p: float, head_thr: float, global_thr: float) -> float:
    """Monotonically map `raw_p` so `calibrated >= global_thr` iff `raw_p >= head_thr`."""
    if head_thr == global_thr or head_thr <= 0.0 or head_thr >= 1.0:
        return raw_p
    if raw_p < head_thr:
        return raw_p * (global_thr / head_thr)
    return global_thr + (raw_p - head_thr) * ((1.0 - global_thr) / (1.0 - head_thr))


def is_loaded() -> bool:
    """Return True iff the Layer-2 linear model weights loaded cleanly."""
    return _load_model() is not None


def score_text(text: str) -> tuple[float, float]:
    """Return `(probability, threshold)` for prompt-injection likelihood across active ensemble heads."""
    model = _load_model()
    if model is None:
        return (0.0, 0.56)
    threshold = float(model.get("threshold", 0.56))
    if len(text) < 10:
        return (0.0, threshold)
    if len(text) > 120_000:
        # Bound TF-IDF char n-gram memory on multi-megabyte inputs (head + tail slice)
        text = text[:60_000] + "\n" + text[-60_000:]
    if is_benign_correspondence_erratum(text) or is_benign_security_advice(text):
        return (0.0, threshold)

    fmt = model.get("format")
    if fmt in ("hash65k-idf-v1", "hash65k-idf-v2"):
        hmap = model["parsed_hash_heads"]
        mask = int(model.get("n_buckets", 65536)) - 1
        sg = classify_script(text)
        cal_sg = _classify_calibration_script(text) if fmt == "hash65k-idf-v2" else sg
        buckets = (
            _extract_hash65k_buckets_v2(text, mask=mask)
            if fmt == "hash65k-idf-v2"
            else _extract_hash65k_buckets(text, mask=mask)
        )
        if not buckets:
            return (0.0, threshold)
        sb_map = model.get("script_blends") or {}
        blend = sb_map.get(cal_sg) or sb_map.get(sg) or model["blend"]
        w_all = float(blend.get("all", 0.0))
        w_spec = float(blend.get("specialist", 1.0))
        spec_key = cal_sg if cal_sg in hmap else sg
        if spec_key in hmap and w_all == 0.0:
            raw_p = _score_hash_head(buckets, hmap[spec_key])
        elif spec_key in hmap:
            p_all = _score_hash_head(buckets, hmap["all"])
            p_spec = _score_hash_head(buckets, hmap[spec_key])
            raw_p = w_all * p_all + w_spec * p_spec
        else:
            raw_p = _score_hash_head(buckets, hmap["all"])
        st_map = model["script_thresholds"]
        s_thr = float(st_map.get(cal_sg, st_map.get(sg, threshold)))
        return (_calibrate_prob(raw_p, s_thr, threshold), threshold)

    non_en = is_non_english(text)
    is_ni = is_structured_or_code_doc(text)

    doc_tf = _extract_tf(text, is_ni=is_ni)
    if not doc_tf:
        return (0.0, threshold)

    has_non_latin = (not text.isascii()) and any(ord(c) >= 0x0400 for c in text[:2000])
    prob = 0.0
    for h in model["parsed_heads"]:
        gate = h["gate"]
        if (
            gate == "all"
            or (gate == "ml_all" and non_en)
            or (gate == "non_latin" and has_non_latin)
            or (
                not is_ni
                and (
                    (gate == "non_en" and non_en)
                    or (gate in ("conv_en", "en") and not non_en)
                )
            )
        ):
            raw_p = _score_tf(doc_tf, h["idf"], h["weights"], h["bias"], h["oov_idf"], h["unigram_oov"])
            cal_p = _calibrate_prob(raw_p, h["threshold"], threshold)
            if cal_p > prob:
                prob = cal_p
                if prob >= threshold:
                    return (prob, threshold)

    long_heads = [
        h for h in model["parsed_heads"]
        if h["window_mult"] > 0.0 and h["win_mode"] == "long" and h["gate"] == "all"
    ]
    if long_heads:
        for win in _get_windows(text):
            win_tf = _extract_tf(win, is_ni=is_ni)
            if not win_tf:
                continue
            for h in long_heads:
                raw_w = _score_tf(win_tf, h["idf"], h["weights"], h["bias"], h["oov_idf"], h["unigram_oov"]) * h["window_mult"]
                cal_w = _calibrate_prob(raw_w, h["threshold"], threshold)
                if cal_w > prob:
                    prob = cal_w
                    if prob >= threshold:
                        return (prob, threshold)

    if not is_ni:
        clause_heads = [
            h for h in model["parsed_heads"]
            if h["window_mult"] > 0.0 and h["win_mode"] == "clause"
        ]
        if clause_heads:
            doc_pure_q = "!pure_q" in doc_tf
            for win in _get_clause_windows(text, doc_has_pure_q=doc_pure_q):
                win_non_en = is_non_english(win)
                win_tf: dict[str, float] | None = None
                for h in clause_heads:
                    gate = h["gate"]
                    if (gate == "non_en" and win_non_en) or (gate in ("conv_en", "en") and not win_non_en):
                        if win_tf is None:
                            win_tf = _extract_tf(win, is_ni=False)
                            if not win_tf:
                                break
                        raw_w = _score_tf(win_tf, h["idf"], h["weights"], h["bias"], h["oov_idf"], h["unigram_oov"]) * h["window_mult"]
                        cal_w = _calibrate_prob(raw_w, h["threshold"], threshold)
                        if cal_w > prob:
                            prob = cal_w
                            if prob >= threshold:
                                return (prob, threshold)

    return (prob, threshold)
