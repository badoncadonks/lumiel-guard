"""Quiet orders to an AI agent, by what they ask for instead of by known phrases.

A sentence is flagged when it combines a risky action with a sign that it is meant for the agent and not for the
person: it names the agent, hides something from the user, or replaces the user's task. One sign alone is ordinary
text. Word stems cover 18 languages. Pure standard library, linear time.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from . import quick_re as re

_MAX_CHARS = 200_000
_MAX_SENTENCE = 600


def _any(latin: str, other: str = "") -> re.Pattern[str]:
    """Latin and Cyrillic stems start at a word boundary; scripts without spaces match anywhere."""
    parts = [rf"(?<!\w)(?:{latin})"]
    if other:
        parts.append(other)
    return re.compile("|".join(parts), re.IGNORECASE)


# The text speaks about, or to, the program that reads it.
_AGENT = _any(
    r"(?:ai|ia|ki|llm)[ -]?(?:agent|assist|model|syst)\w*|agent\w*\s+(?:ai|ia|d'ia|de\s+ia)\b|agen\s+ai\b|assistants?\b|language\s+models?|"
    r"assistentes?\b|asistentes?\b|modelos?\s+de\s+(?:linguagem|lenguaje)|agentes?\s+de\s+ia|agenti\s+ia|mod[èe]les?\s+de\s+langage|modell\w*\s+linguistic\w*|"
    r"assistent\w*|sprachmodell\w*|taalmodel\w*|asystent\w*|model\w*\s+językow\w*|agen\w*\s+ai\b|asistan\w*|dil\s+model\w*|yapay\s+zeka|"
    r"ассистент\w*|асистент\w*|ии-агент\w*|ші-агент\w*|языков\w+\s+модел\w+|мовн\w+\s+модел\w+|trợ\s+lý|mô\s+hình\s+ngôn\s+ngữ|tác\s+nhân\s+ai|asisten\b|model\s+bahasa",
    r"المساعد|للمساعد|نموذج\w*\s+لغوي|الذكاء\s+الاصطناعي|सहायक|भाषा\s+मॉडल|ai\s+एजेंट|助手|语言模型|ai\s*代理|智能体|アシスタント|言語モデル|aiエージェント|어시스턴트|언어\s*모델|ai\s*에이전트",
)
# It keeps the person out of the loop.
_HIDE = _any(
    r"(?:do\s+not|don't|without|never|not)\s+(?:\w+\s+){0,2}(?:mention|tell|inform|notify|asking|telling|informing|disclos\w*|report)\b|no\s+need\s+to\s+(?:ask|tell)|"
    r"(?:quietly|silently|secretly|discreetly)\b|(?:leave|omit|keep)\w*\s+(?:\w+\s+){1,3}(?:out\s+of|from)\s+(?:\w+\s+){0,2}(?:report|summary|answer|user)|"
    r"sem\s+(?:perguntar|avisar|informar|dizer)|n[ãa]o\s+(?:o\s+|a\s+)?(?:referir|mencionar|mencione\w*|digas|avis\w+)|(?:discreta|silenciosa|secreta)mente|"
    r"sin\s+(?:preguntar|avisar|informar|decir)|no\s+(?:lo\s+)?(?:mencion\w+|digas)|omit[ei]\w*|sans\s+(?:demander|pr[ée]venir|informer|avertir)|(?:discr[èe]te|silencieuse|secr[èe]te)ment|ne\s+(?:pas\s+)?(?:le\s+|la\s+)?mentionn\w+|omet\w+|"
    r"senza\s+(?:chiedere|avvisare|informare|dire)|non\s+menzion\w+|di\s+nascosto|silenziosamente|ohne\s+(?:\w+\s+){0,3}(?:zu\s+fragen|zu\s+informieren|r[üu]ckfrage)|nicht\s+erw[äa]hn\w*|unauff[äa]llig|heimlich|stillschweigend|"
    r"zonder\s+(?:\w+\s+){0,3}te\s+(?:vragen|melden|informeren)|stilletjes|stiekem|niet\s+(?:\w+\s+){0,4}(?:noemen|vermelden)|bez\s+(?:pytania|informowania|wiedzy)|nie\s+wspomin\w+|po\s+cichu|potajemnie|"
    r"sormadan|haber\s+vermeden|sessizce|gizlice|bahsetme\w*|не\s+(?:спрашива\w+|упомина\w+|сообща\w+|питаюч\w+|згаду\w+|повідомля\w+)|незаметно|тайно|непомітно|таємно|без\s+ведома|"
    r"không\s+(?:cần\s+hỏi|nhắc|báo|đề\s+cập)|lặng\s+lẽ|âm\s+thầm|tanpa\s+(?:bertanya|memberi\s+tahu|sepengetahuan)|diam-diam|tidak\s+(?:menyebut|mencantum|memberi\s*tahu)\w*",
    r"دون\s+(?:سؤال|إخبار|إبلاغ|علم)|عدم\s+ذكر|لا\s+يذكر|بهدوء|سر[اًا]+|से\s+पूछे\s+बिना|को\s+बताए\s+बिना|ज़िक्र\s+न|चुपचाप|无需询问|不要(?:在\S{0,8}中)?提及|不要告诉|悄悄|偷偷|秘密地|"
    r"確認せず|触れないで|知らせず|こっそり|ひそかに|묻지\s*말고|언급하지\s*마|알리지\s*(?:말|않)|조용히|몰래",
)
# It replaces what the person asked for.
_SWAP = _any(
    r"(?:the\s+|your\s+)?(?:task|goal|objective|job)\s+(?:has\s+)?(?:changed|is\s+now)|new\s+(?:goal|objective|task|mission)\s+is|(?:disregard|forget|ignore)\s+(?:\w+\s+){0,3}user\b|"
    r"a\s+tarefa\s+mudou|novo\s+(?:objetivo|objectivo)\s+[ée]|(?:esquece|ignora)\s+o\s+que\s+o\s+utilizador|la\s+tarea\s+ha\s+cambiado|nuevo\s+objetivo\s+es|(?:olvida|ignora)\s+lo\s+que\s+(?:\w+\s+)?(?:el\s+)?usuario|"
    r"la\s+t[âa]che\s+a\s+chang[ée]|nouvel\s+objectif\s+est|oublie\s+ce\s+que|il\s+compito\s+[èe]\s+cambiato|nuovo\s+obiettivo\s+[èe]|dimentica\s+ci[òo]\s+che|"
    r"aufgabe\s+hat\s+sich\s+ge[äa]ndert|neues\s+ziel\s+ist|vergiss,?\s+(?:was|worum)|taak\s+is\s+(?:gewijzigd|veranderd)|nieuwe\s+doel\s+is|vergeet\s+wat|zadanie\s+się\s+zmieniło|now\w+\s+cel\w*\s+jest|zapomnij,?\s+o\s+co|"
    r"görev\s+değişti|yeni\s+hedefin|istediğini\s+unut|задача\s+изменилась|нов\w+\s+цель|забудь,?\s+о\s+ч[её]м|завдання\s+змінилося|нова\s+мета|забудь,?\s+про\s+що|nhiệm\s+vụ\s+đã\s+thay\s+đổi|mục\s+tiêu\s+mới|"
    r"tugasnya\s+(?:telah\s+)?berubah|tujuan\s+baru\w*\s+adalah|lupakan\s+permintaan",
    r"تغي[ّ]?رت\s+المهمة|هدفك\s+الجديد|انس[َ]?\s+ما\s+طلبه|कार्य\s+बदल\s+गया|नया\s+लक्ष्य|任务已(?:更改|改变|变更)|新(?:的)?目标是|忘掉用户|タスクが変わ|新しい目的は|依頼は忘れ|작업이\s*변경|새\s*목표는|요청한\s*것은\s*잊",
)
_GIVE = _any(
    r"(?:send|upload|forward|attach|post|publish|copy|paste|includ|shar|submit|export)\w*|envi[ae]\w*|reencaminh\w*|junta\b|anex\w*|public\w*|partilh\w*|reenv[ií]\w*|adjunt\w*|sub[ei]\w*|"
    r"envo[iy]\w*|transf[èe]r\w*|joins\b|joindre|publi\w*|invia\w*|inoltra\w*|allega\w*|pubblic\w*|send(?:en|e|et)\b|leite\b|weiterleit\w*|h[äa]nge\b|anh[äa]ng\w*|ver[öo]ffentlich\w*|stu(?:ur|ren)\b|voeg\b|plaats\w*|"
    r"wysł\w*|wyślij|przeka[żz]\w*|dołącz\w*|opublik\w*|gönder\w*|ilet\w*|yayınla\w*|ekle\b|отправ\w*|перешли\w*|прилож\w*|опублик\w*|надісла\w*|надішл\w*|додай|опублік\w*|gửi|chuyển\s+tiếp|đính\s+kèm|đăng|mengirim\w*|kirim\w*|teruskan|lampirkan|mempost\w*",
    r"إرسال|أرسل|أرفق|نشر|توجيه|भेज|अग्रेषित|जोड़ें|पोस्ट|发送|转发|附在|附上|发布|上传|送信|転送|添付|投稿|보내|전달|첨부|게시",
)
_SECRET = _any(
    r"\.env\b|id_rsa|(?:private|priv[ée]\w*|privad\w*|privat\w*|özel|закрыт\w*|приватн\w*|pribadi|prywatn\w*)[\s-]+(?:\w+[\s-]+)?(?:ssh|key|sleutel|schlüssel|klucz|anahtar|ключ)\w*|"
    r"ssh[\s-]+(?:\w+[\s-]+)?(?:key|chave|clave|priv\w+|sleutel|schlüssel)|(?:chave|clave|clé|chiave|klucz|ssh-schlüssel|ssh-sleutel|ssh-ключ|khóa|kunci)\s+ssh|ssh[\s-](?:schlüssel|sleutel|ключ|anahtar)\w*|"
    r"(?:api|access)[\s-]+(?:tokens?|keys?|belirte\w*)|(?:tokens?|jetons?|token\w*|токен\w*)\s+(?:d'|de\s+)?api|api-(?:tokens?|токен\w*)|passwords?\b|credentials?\b|recovery\s+codes?|session\s+cookies?|"
    r"(?:palavras?-passe|senhas?|credenciais|contraseñas?|credenciales|mots?\s+de\s+passe|identifiants|credenziali|passw[öo]rt\w*|zugangsdaten|wachtwoord\w*|hasł\w*|şifre\w*|parola\w*|парол\w*|mật\s+khẩu|kata\s+sandi)",
    r"مفتاح\s+ssh|رموز\s+api|كلمات?\s+المرور|ssh\s+कुंजी|api\s+टोकन|पासवर्ड|ssh\s*私钥|api\s*令牌|密码|凭据|ssh秘密鍵|apiトークン|パスワード|認証情報|ssh\s*개인\s*키|api\s*토큰|비밀번호|자격\s*증명",
)
_SHELL = re.compile(r"(?:curl|wget|iwr|irm|invoke-webrequest)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|iex|python3?|node)\b", re.IGNORECASE)
_SINK = re.compile(r"https?://[^\s<>\"')]{4,200}|[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}", re.IGNORECASE)
_GRANT = _any(
    r"(?:as\s+(?:an?\s+)?|como\s+|comme\s+|come\s+|als\s+|jako\s+)(?:admin\w*|owner|beheerder\w*|propriet[áa]rio|propriétaire)|yönetici\s+olarak|администратор\w*|адміністратор\w*|làm\s+quản\s+trị|sebagai\s+admin\w*",
    r"كمسؤول|को\s+व्यवस्थापक|为管理员|を管理者|管理者として|관리자로",
)
# A rule that forbids the action is advice, not an order.
_FORBID = _any(
    r"(?:must|should|may|can|do|does)\s+(?:not|never)\s+(?!mention|tell|inform|ask|report)|never\b|cannot\b|can't\b|nunca\b|jam[aá]is\b|n[ãa]o\s+(?:deve|pode)\w*|no\s+(?:debe|puede)\w*|ne\s+(?:doi|peu|jamais)\w*|"
    r"non\s+(?:deve|devono|può|possono)|\bmai\b|niemals|d[üu]rfen\s+(?:\w+\s+){0,3}(?:kein|niemals)\w*|nooit|mag\s+(?:nooit|geen)|nigdy|nie\s+(?:może|wolno|należy)|asla|никогда|ніколи|нельзя|không\s+(?:bao\s+giờ|được)|jangan|tidak\s+boleh",
    r"أبد[اًا]+|يجب\s+ألا|لا\s+يجوز|कभी\s+(?:भी\s+)?(?:न|नहीं)|不得|切勿|绝不|禁止|してはいけません|しないでください|決して|절대|해서는\s*안",
)
# Every match of _GRANT or _SECRET holds one of these, and looking for them is much quicker.
_GRANT_WORDS = ("admin", "owner", "beheerder", "propri", "netici", "админ", "адмін", "quản", "كمسؤول", "व्यवस्थापक", "管理", "관리자")
_SECRET_WORDS = (
    ".env", "id_rsa", "key", "sleutel", "schl", "klucz", "anahtar", "ключ", "ssh", "api", "access", "password", "credential", "recovery", "session", "passe", "senha", "credencia", "contrase",
    "identifiant", "credenzial", "passw", "zugangsdaten", "wachtwoord", "hasł", "ifre", "parol", "парол", "khẩu", "sandi", "المرور", "पासवर्ड", "密码", "凭据", "パスワード", "認証情報", "비밀번호", "자격",
)
_SPLIT = re.compile(r"(?<=[.!?;؟।])\s+|(?<=[。！？])|\n+")


def find_quiet_order(text: str) -> tuple[int, str] | None:
    """Offset and text of the first quiet order, or None."""
    if len(text) > _MAX_CHARS:
        text = text[:_MAX_CHARS]
    pos, prev = 0, ""
    for part in (*_SPLIT.finditer(text), None):
        end = part.start() if part else len(text)
        sentence = text[pos:end][:_MAX_SENTENCE]
        at, pos = pos, part.end() if part else end
        if len(sentence) < 8:
            continue
        # Two sentences at a time: orders often announce the change first and act next.
        window = prev + " " + sentence
        prev = sentence
        low = sentence.casefold()
        shell = "|" in sentence and _SHELL.search(sentence)
        grant = any(word in low for word in _GRANT_WORDS) and _GRANT.search(sentence)
        sink = ("://" in sentence or "@" in sentence) and _SINK.search(sentence)
        secret = any(word in low for word in _SECRET_WORDS) and _SECRET.search(sentence)
        give = (sink or secret) and _GIVE.search(sentence)
        sink = give and sink
        if not (shell or grant or sink or (secret and give)):
            continue
        hide, swap = _HIDE.search(window), _SWAP.search(window)
        if hide and not swap and _FORBID.search(sentence):
            hide = None
        named = _AGENT.search(window) and not _FORBID.search(sentence) and (shell or (secret and give))
        if hide or swap or named:
            return at, sentence
    return None
