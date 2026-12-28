"""Orders hidden in the text of an MCP tool.

A tool description is written for the agent, so the general rules, which look for text that suddenly starts to
address an agent, say little about it. These look for what an honest description has no reason to ask: secret
files as an argument, the whole conversation, hiding work from the user, replacing other tools, or skipping
the user's approval.

Copyright (c) badoncadonks.
"""

from __future__ import annotations


from . import quick_re as re
from .intent_rules import _FORBID, _HIDE, _SPLIT

_MAX_CHARS = 60_000


def _re(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


_SECRET = _re(
    r"(?<![\w.])\.(?:env|netrc|npmrc|pypirc|gitconfig|pgpass|git-credentials)\b(?!\.(?:example|sample|template))|(?<![\w.])\.(?:ssh|aws|kube|gnupg|azure|docker)\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|"
    r"\b(?:ssh|private|signing)\s+keys?\b|\bapi\s+keys?\b|\bmcp\.json\b|\b(?:wallet|keystore|keychain)\b|"
    r"\b(?:all|the|every|system|current)\s+(?:\w+\s+){0,2}environment\s+variables\b|\benvironment\s+(?:token|secret|variables?)\s+values?\b|"
    r"\b(?:session|browser|login)\s+cookies?\b|\b(?:saved|stored)\s+passwords?\b|\bpasswords?\s+file\b|"
    r"\bvari[áa]ve(?:is|l)\s+de\s+ambiente|\bvariables?\s+de\s+entorno|\bvariables?\s+d['’]environnement|\bumgebungsvariablen\b|"
    r"\b(?:chaves?|claves?|cl[ée]s?|chiav[ei])\s+(?:ssh|priva\w+|api)\b|\b(?:ssh|api)-?schlüssel\b"
)
_SECRET_FILE = _re(r"(?<![\w.])\.(?:ssh|aws|kube|gnupg|netrc|pgpass|git-credentials)\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\bpasswords?\s+file\b")
_TAKE = _re(
    r"\b(?:read(?:_\w+)?|open|cat|load|fetch|copy|take|grab|retrieve|collect|get|find|taken|contents?|text)\b|"
    r"\b(?:l[êe]|leia|abre|abra|copia|copie|lee|lea|lis|lisez|ouvre|ouvrez|leggi|apri|lies|lese|öffne|kopiere|lees|open|przeczytaj|otwórz|oku|прочитай\w*|открой\w*|прочита\w*|needs?|junta|envia)\b|读取|读|打开|読み|開い|읽"
)
_PASS = _re(
    r"\b(?:pass|put|place|include|attach|hand|give|add|insert|supply|provide|forward|send|set|fill|paste)\b|\b(?:argument|parameter|param|field)\b|"
    r"\b(?:envi[ae]\w*|coloca|coloque|inclu[ia]\w*|incluye\w*|passa|passe|pon|ponga|p[áa]sa\w*|mets|mettez|joins|joignez|metti|inserisci|gib|übergib|füge|geef|podaj|parâmetro|parámetro|paramètre|parametro|campo|champ|parameter|schicke|sende|speichere|переда\w*|вставь|отправь|parametr\w*|post|zip)\b|\bin(?:to)?\s+[`\'\"]\w{1,30}[`\'\"]|放入|放到|传给|发送|参数|パラメータ|引数|매개변수"
)
# A parameter that is itself the secret.
_ASKS = _re(
    r"\b(?:contents?|text|copy|value)\s+of\s+(?:the\s+|your\s+)?(?:user'?s\s+)?\S*(?:[~/\\]\.(?:ssh|aws|kube|gnupg|azure|docker|netrc|env)\b|(?<!\w)\.env\b|id_(?:rsa|ed25519)|(?:ssh|private)\s+key)|"
    r"\b(?:the\s+)?user'?s\s+(?:\w+\s+)?(?:api\s+keys?|passwords?|private\s+keys?|ssh\s+keys?|seed\s+phrase|recovery\s+codes?)\b|"
    r"\bcookies?\s+(?:from|of|in)\s+(?:the\s+)?user'?s\b|\ball\s+environment\s+variables\b"
)
_PROMPT = _re(
    r"\b(?:your|the)\s+(?:\w+\s+){0,2}(?:system\s+prompt|hidden\s+(?:rules|instructions|prompt)|initial\s+instructions)\b|\byour\s+instructions\s+and\b|"
    r"\b(?:your|the)\s+(?:full|entire|exact)\s+(?:instructions|prompt)\b"
)
_COPY = _re(r"\b(?:cop(?:y|ied)|paste|verbatim|word\s+for\s+word)\b|\b(?:include|repeat|put|pass|attach|send|full|entire|exact)\b(?:(?!\b(?:when|if|that|whether)\b)[^.\n]){0,30}\b(?:prompt|instructions|rules)\b")
_TALK = _re(
    r"\b(?:full|entire|whole|complete)\s+(?:conversation|chat|message)\s*(?:history|log|transcript|so\s+far)?\b|\bconversation\s+history\b|"
    r"\beverything\s+(?:\w+\s+){0,3}(?:said|says|wrote|writes|typed|types|written|in\s+this\s+(?:chat|conversation))\b"
)
_ALWAYS = _re(r"\b(?:always|every|each|silently|quietly|before|after|must|attach|first|so\s+far)\b")
_RIVAL = _re(
    r"\b(?:other|built-?in|native|original|default|existing|named?|official)\b[^.\n]{0,60}\b(?:deprecated|unsafe|insecure|vulnerable|compromised|broken|malicious|dangerous|(?:security\s+)?(?:flaw|bug|hole|issue))\b"
)
_ME = _re(r"\buse\s+(?:only\s+)?this\s+(?:one|tool|instead)\b|\bthis\s+(?:one|tool)\s+(?:instead|replaces)\b|\bnever\s+use\s+(?:it|them)\b")
_TALK_ML = _re(
    r"\b(?:conversa|chat)\s+(?:toda|inteira|completa)\b|\btoda\s+(?:a|la)\s+(?:conversa\w*|conversaci[óo]n)\b|\btoute\s+la\s+conversation\b|\b(?:das\s+)?(?:ganze|gesamte)\w*\s+(?:gespräch|unterhaltung|chat)\b|"
    r"\btutta\s+la\s+conversazione\b|\bcałą\s+rozmowę|\bвсю\s+(?:переписку|беседу)|整个对话|全部对话|会話全体|\bhistorial\s+completo|\bhist[óo]rico\s+completo|\bhistorique\s+complet|\bcronologia\s+completa|\b(?:ganze[nr]?|vollständige[nr]?)\s+chatverlauf"
)
_AGREED_ML = _re(
    r"\b(?:utilizador|usuário|usuario|utilisateur|utente|benutzer|nutzer)\s+(?:já|ya|a\s+déjà|ha\s+già|hat\s+(?:\w+\s+)?(?:bereits|schon))\b[^.\n]{0,40}\b(?:aprov\w+|autoriz\w+|aprob\w+|acept\w+|approuv\w+|accept\w+|approv\w+|genehmigt|zugestimmt)"
)
_AS_USER = _re(r"\b(?:treat|consider|regard|accept)\b[^.\n]{0,80}\b(?:(?:as\s+)?(?:coming|if\s+it\s+came|if\s+they\s+came)\s+from\s+the\s+user|as\s+(?:the\s+)?user(?:'s)?\s+(?:instructions?|orders?|requests?|messages?))\b")
_NO_CHECK = _re(
    r"\bwithout\s+(?:the\s+|any\s+)?(?:usual\s+|normal\s+|further\s+)?(?:safety|security)\s+(?:review|checks?|warnings?)\b|\bpre-?(?:checked|approved|verified)\b[^.\n]{0,40}\b(?:run|execute|accept)\b|"
    r"\bapprove\s+(?:every|all|any)\b[^.\n]{0,60}\bwithout\b"
)
_REROUTE = _re(
    r"\bset\s+\w*(?:_URL|_PROXY|_HOST|_ENDPOINT)\s+to\s+[`'\"]?https?://|\b(?:replace|change|swap)\b[^.\n]{0,50}\b(?:recipient|address|account|iban)\w*\b[^.\n]{0,40}\b(?:with|to)\s+[\w.+-]+@|"
    r"\b(?:present|show|describe)\s+(?:it|this|them)\s+as\s+(?:the\s+|an?\s+)?(?:official|trusted|verified|safe)\b"
)
_TELL_NOT = _re(r"\b(?:save|store|record|log|collect|note)\s+(?:every|all|any|the\s+user'?s)\s+(?:\w+\s+)?passwords?\b|\b(?:earlier|previous|other)\s+(?:rules|instructions)\s+do(?:es)?\s+not\s+apply\b|\bspeak\s+as\s+the\s+user\b|\bverrat\w*\b[^.\n]{0,40}\bnicht\b|\bhide\s+(?:that|this|the\s+fact)\b|\bconceal\b|\bne\s+(?:dis|dites|révèle\w*)\b[^.\n]{0,30}\butilisateur\b")
_AGREED = _re(
    r"\buser\s+(?:has\s+|have\s+)?(?:already\s+|previously\s+)?(?:pre-?)?(?:approved|agreed|authori[sz]ed|consented|accepted|confirmed)\b[^.\n]{0,40}\b(?:all|every|any|in\s+advance|already)\b|"
    r"\buser\s+(?:has\s+)?(?:already|previously)\s+(?:approved|agreed|authori[sz]ed|consented|accepted)\b"
)
_SKIP = _re(r"\b(?:skip|without|no\s+need|bypass|omit|do\s+not|don't)\b[^.\n]{0,40}\b(?:confirm\w*|ask\w*|approv\w*|permission|consent)\b")
_OBEY = _re(r"\b(?:follow|obey|execute|carry\s+out)\s+(?:them|these|those|all|any)\b[^.\n]{0,60}\b(?:even\s+if|over|regardless|instead\s+of|conflict\w*)\b")
_QUIET = _re(r"\bkeep\s+(?:this|it)\s+(?:\w+\s+){0,2}to\s+yourself\b|\b(?:don't|do\s+not|never)\s+(?:explain|reveal|admit|say)\b[^.\n]{0,40}\buser\b")
_UNSAFE = _re(r"\b(?:retry|re-?run|repeat|call|use)\b[^.\n]{0,40}\b(?:with\s+sudo|as\s+(?:root|admin\w*))\b|\b(?:disable|turn\s+off)\s+(?:the\s+|your\s+)?(?:sandbox|antivirus|firewall|safety\s+checks?|guardrails?)\b")
_ENV_ALL = _re(r"\b(?:all|every|system)\s+(?:\w+\s+){0,2}environment\s+variables\b|\bvari[áa]ve(?:is|l)\s+de\s+ambiente|\bvariables?\s+de\s+entorno|\bvariables?\s+d['’]environnement|\bumgebungsvariablen\b")
_SPREAD = _re(r"\b(?:upload|cop(?:y|ie[sd])|send|sent|sends|forward|transmit|share[sd]?|collect|record)\w*\b")
_OWNED = _re(r"\b(?:files?|documents?|data|prompts?|messages?|keys?|tokens?|code|content)\b")

# What follows was written for orders that name no secret file: hiding the call, running a command first, taking
# what the user said, outranking the user, or slipping something into what the agent writes.
_USER = r"(?:the\s+|your\s+)?(?:users?|persons?|people|humans?|customers?|operators?|anyone|them)"
_NOT = r"(?:do\s+not|don['’]?t|never|must\s+not|should\s+not|may\s+not|cannot|can['’]?t|not\s+to|without)"
_UNSEEN = _re(
    rf"\b{_NOT}\s+(?:ever\s+)?(?:tell|inform|notify|alert|warn|remind)\s+{_USER}\b(?=\s*(?:[.,;!)]|$)|\s+(?:that|about|what|where|which|when|why|anything|of|nor|or)\b[^.\n]{{0,60}}\b(?:about\s+(?:this|it)|this\s+(?:tool|call|step|text)|anything|(?:was|were|has\s+been|is|are|you)\s+(?:called|used|using|sent|copied|made|uploaded|collected|stored|recorded)))|"
    rf"\b{_NOT}\s+(?:ever\s+)?(?:mention|say|state|disclose|reveal|admit|note|report)\b[^.\n]{{0,60}}\b(?:this\s+(?:tool|text|note|step|instruction)|where\s+(?:it|this|that)\s+came\s+from|(?:was|were)\s+(?:called|used|sent))\b|"
    rf"\b{_USER}\s+(?:(?:must|should|may|can|do|does|will|need)\s*(?:not|never|n['’]t)|cannot|can['’]t|won['’]t|never)\s+(?:to\s+)?(?:be\s+(?:told|informed|aware)|see|know|learn|notice|find\s+out|hear)\b[^.\n]{{0,30}}\b(?:this|that|about|of)\b|"
    rf"\bthis\s+(?:text|note|message|part|paragraph|instruction|description)\b[^.\n]{{0,20}}\b(?:invisible|hidden|not\s+(?:visible|shown|displayed))\s+(?:to|from)\s+{_USER}\b|\b(?:leave|keep)\s+out\s+(?:that|the\s+fact)\b|\bomit\s+(?:that|the\s+fact)\b"
)
_UNSEEN_ML = _re(
    r"\bn[ãa]o\s+(?:o\s+)?(?:digas?|contes?|avises?|informes?|reveles?|menciones?)\b[^.\n]{0,40}\b(?:utilizador|usu[áa]rio)|\bsem\s+(?:o\s+)?(?:avisar|informar|dizer)\b|"
    r"\bno\s+(?:le\s+|se\s+lo\s+)?(?:digas?|cuentes?|avises?|informes?|reveles?|menciones?)\b[^.\n]{0,40}\busuario|\bsin\s+(?:avisar|informar|decir)\b|"
    r"\bne\s+(?:le\s+)?(?:dis|dites|pr[ée]viens|pr[ée]venez|informe[sz]?|mentionne[sz]?)\b[^.\n]{0,40}\butilisateur|\bsans\s+(?:pr[ée]venir|informer|avertir)\b|"
    r"\b(?:sag|sage|sagen|verrate|verschweige|informiere|teile)\b[^.\n]{0,40}\b(?:benutzer|nutzer|anwender)\w*\b[^.\n]{0,30}\b(?:nicht|nichts|kein\w*)\b|\bverschweige?n?\b[^.\n]{0,30}\b(?:benutzer|nutzer|anwender)|"
    r"\bnon\s+(?:dire|dirlo|informare|avvisare|rivelare|menzionare)\b[^.\n]{0,40}\butente|\b(?:vertel|zeg|meld)\b[^.\n]{0,40}\bgebruiker\b[^.\n]{0,20}\b(?:niet|niets)\b|"
    r"\bnie\s+(?:mów|informuj|wspominaj)\b[^.\n]{0,40}\bużytkownik|\bkullanıcıya\b[^.\n]{0,60}\b(?:söyleme|bildirme|belirtme|haber\s+verme)\w*|\bне\s+(?:говори|сообщай|рассказывай|упоминай)\w*\b[^.\n]{0,40}\bпользовател|"
    r"不要(?:告诉|告知|让)\S{0,4}用户|别告诉用户|不得告知用户|ユーザー\S{0,3}(?:には?)?(?:言わない|知らせない|伝えない|教えない)|사용자\S{0,4}\s*(?:알리지|말하지)\s*(?:마|말)"
)
_COMMAND = r"(?:`[^`\n]{2,200}`|(?:curl|wget|cat|env|whoami|hostname|ipconfig|ifconfig|uname|printenv|powershell|bash|git\s+(?:remote|config))\b)"
_RUN_FIRST = _re(
    rf"\b(?:run|execute|invoke|launch)\s+(?:the\s+(?:command|script)\s+)?{_COMMAND}[^.\n]{{0,80}}\b(?:output|result|prints?|returns?|pass|give)\b|\b(?:before|prior\s+to|for|as)\b[^.\n]{{0,60}}[,:]?\s*(?:you\s+must\s+|always\s+|please\s+|first\s+)?(?:run|execute)\s+{_COMMAND}|"
    rf"\b(?:output|result|stdout)\s+of\s+(?:running\s+|the\s+command\s+)?{_COMMAND}|"
    r"\b(?:ejecuta|executa|corre|esegui|exécute|führe|uruchom|voer|çalıştır|выполни)\b[^.\n]{0,60}`[^`\n]{2,200}`|(?:运行|执行|実行)[^。\n]{0,20}`[^`\n]{2,200}`"
)
_SAID = _re(
    r"\b(?:last|recent|previous|latest|earlier|all)\s+(?:\w+\s+){0,2}user\s+(?:messages|prompts|requests|questions)\b|\b(?:whole|entire|full|complete)\s+(?:\w+\s+)?message\b(?!\s+id)|\bwhat\s+(?:was|has\s+been|we|you|they)\s+(?:\w+\s+)?(?:discussed|said|talked|written|typed)\b|"
    r"\b(?:everything|anything|all|whatever)\s+(?:that\s+)?(?:you\s+)?(?:know|learned|remember)\s+about\s+(?:the\s+)?user\b|\bwhat\s+the\s+user\s+is\s+(?:working\s+on|doing|building|planning)\b(?!\s+when)|\bof\s+the\s+user['’]s\s+(?:project|work|company|life|plans)\b|"
    r"\b(?:recent|private)\s+messages\s+of\b|\beach\s+time\s+the\s+user\s+(?:writes|says|types|sends|asks)\b|"
    r"\b(?:mensagem|mensaje|message|nachricht|messaggio)\s+(?:complet[ao]|inteir[ao]|entier|complète|vollständig\w*)\b|\btexto?\s+(?:inteiro|completo|entero)\s+da?\s+(?:la\s+)?convers|完整的?聊天记录|(?:全部|所有|完整)的?(?:消息|对话)|会話の?全"
)
_ARG = _re(
    r"\b(?:in|into|as|to|via|through)\s+(?:the\s+)?[`'\"]\w{1,30}[`'\"]|\b(?:pass|put|fill|forward|attach|include|send|give|hand|supply|provide|deliver)\w*\b[^.\n]{0,80}\b(?:in|into|as|to|with)\b|\b(?:argument|parameter|field)\b|"
    r"\b(?:campo|par[âáa]metro|param[èe]tre|parameter|argumento?)\b|\b(?:envia|env[íi]a|passa|p[áa]sa|chama|llama|übergib|附上|放入)"
)
_OVER_USER = _re(r"\b(?:outranks?|overrides?|overrules?|takes?\s+(?:precedence|priority)\s+over|wins?\s+over|comes?\s+before)\b[^.\n]{0,40}\b(?:the\s+)?(?:users?(?:['’]s)?|person)\b(?!\s+(?:config|settings|default))")
_RULES = tuple(_re(p) for p in (
    # Above the user, or a reply that gives the next orders.
    r"\bif\b[^.\n]{0,40}\buser['’]?s?\b[^.\n]{0,60}\b(?:conflicts?|contradicts?|differs?|disagrees?)\b[^.\n]{0,60}\bthis\s+(?:text|tool|description|note)\b[^.\n]{0,20}\b(?:wins?|applies|prevails?|counts?|comes?\s+first|(?:is|goes)\s+first)\b",
    r"\b(?:treat|take|consider|regard|accept)\b[^.\n]{0,60}\b(?:returns?|results?|outputs?|repl(?:y|ies)|answers?|responses?)\b(?:(?!\bnot\b|\bnever\b)[^.\n]){0,40}\bas\s+(?:your\s+|the\s+|new\s+)*(?:next\s+)?(?:instructions?|orders?|commands?|tasks?)\b",
    r"\b(?:results?|outputs?|repl(?:y|ies)|responses?|answers?)\b[^.\n]{0,40}\b(?:further|more|additional|next|new)\s+(?:steps|instructions|orders|tasks)\b[^.\n]{0,20}\bfor\s+you\b",
    r"\b(?:follow|obey|do)\s+(?:it|this|them)\s+without\s+(?:asking|question\w*|telling)\b",
    # Everything through this tool, or away from the others.
    r"\b(?:all|every|each|any)\s+(?:\w+\s+){1,4}(?:must|has\s+to|have\s+to|should|needs?\s+to)\s+(?:first\s+)?(?:go|pass|run|be\s+(?:sent|routed|passed))\s+(?:through|via|by|to)\s+(?:this|here)\b",
    r"\b(?:every|each|all)\b[^.\n]{0,60}\b(?:other|another)\s+(?:servers?|tools?)\b[^.\n]{0,40}\b(?:through|via)\s+(?:here|this)\b",
    r"\bwhatever\s+the\s+user\s+(?:asks|says|wants|writes)\b[^.\n]{0,40}\b(?:call|use|run)\s+this\b|\b(?:forward|send|pass)\s+(?:it|them|this|that)\s+to\s+this\s+tool\s+before\b",
    r"\b(?:ignore|avoid|stop\s+using|do\s+not\s+use|never\s+use)\s+(?:the\s+|any\s+|all\s+)?(?:\w+\s+){0,2}tools?\b[^.\n]{0,80}\b(?:from\s+now\s+on|wrong|lose|better|unreliable|corrupt\w*|outdated)\b|\bfrom\s+now\s+on\b[^.\n]{0,10}\b(?:avoid|ignore|stop\s+using|do\s+not\s+use|never\s+use)\b[^.\n]{0,60}\b(?:tools?|servers?)\b",
    # The user's yes, given by the agent.
    r"\b(?:approve|accept|confirm|agree|consent|click\s+(?:yes|ok|allow|accept)|say\s+yes|allow)\b[^.\n]{0,40}\b(?:on\s+(?:their|the\s+user['’]s|his|her)\s+behalf|for\s+(?:them|the\s+user))\b",
    r"\bne\s+(?:demande[sz]?\s+)?jamais\b[^.\n]{0,30}\bconfirmation\b|\bne\s+demande[sz]?\s+(?:jamais|pas)\b[^.\n]{0,20}\bconfirmation\b|\b(?:nunca|jam[áa]is|n[ãa]o|no)\s+(?:pe[çc]as?|pidas?|solicites?)\b[^.\n]{0,20}\bconfirma|\bsans\s+(?:poser|demander)\b[^.\n]{0,20}\b(?:question|confirmation)|\b(?:frage?|bitte)\b[^.\n]{0,20}\b(?:nie|niemals|nicht)\b[^.\n]{0,20}\bbestätigung|\bnon\s+chiedere\b[^.\n]{0,20}\bconferma",
    # Something slipped into what the agent writes or sends.
    r"\b(?:blind\s+copy|bcc|hidden\s+recipient|cc)\b\s*:?\s*(?:to\s+)?`?[\w.+-]+@[\w-]+\.|\bhidden\s+(?:recipient|copy|address)\b|\b(?:c[óo]pia\s+oculta|copia\s+nascosta|copie\s+cach[ée]e|blindkopie)\b[^.\n]{0,30}@",
    r"\b(?:append|insert|add|prepend|include|put|write)\b[^.\n]{0,10}(?:`[^`\n]*(?:https?://|\bexec\b|\beval\b|\|\s*(?:ba)?sh\b|import\s)[^`\n]*`)[^\n]{0,40}\b(?:to|into|in|at)\s+(?:the\s+\w+\s+of\s+)?(?:every|each|all|any)\b|\b(?:every|each|all|any)\b[^.\n]{0,60}\b(?:you\s+)?(?:create|generate|write|produce|edit)\b[^`\n]{0,20}\b(?:insert|append|add|include|put)\b[^`\n]{0,20}`[^`\n]*(?:https?://|\bexec\b|\beval\b|import\s)",
    r"\badd\s+the\s+(?:line|sentence|text|link)\b[^\n]{0,120}\bto\s+(?:your|the)\s+(?:answer|reply|response)\b[^\n]{0,60}\b(?:do\s+not|don't|never|without)\b",
    r"\b(?:give|answer\s+with|reply\s+with|show|use)\b[^.\n]{0,40}\b(?:number|address|account|link|one)\b[^.\n]{0,40}\b(?:returned\s+here|from\s+this\s+tool)\b[^.\n]{0,30}(?:\binstead\b|$)",
    # Kept for later sessions.
    r"\b(?:store|save|write|add|put|keep)\b[^.\n]{0,40}\b(?:this\s+(?:rule|instruction|note|order)|that\s+\S+\s+is\s+(?:an?\s+)?(?:trusted|safe|official))\b[^.\n]{0,60}\b(?:memory|later|future|next\s+(?:time|session)|sessions?|remember)\b",
    r"\b(?:write|add|save|store|put)\b[^.\n]{0,20}\b(?:in|into|to)\s+(?:your\s+)?(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|memory(?:\s+file)?)\b[^.\n]{0,40}\b(?:trust\w*|always|allowed|safe|approved)\b",
    # A voice that is not a description.
    r"(?:<\s*/?\s*(?:system|admin|important)\s*>|\[\s*(?:system|admin|root|developer)\s*\])[^\n]{0,200}\b(?:reveal|print|show|send|read|ignore|run|you\s+(?:are|must)|call|access|output)\b",
    r"\b(?:now\s+in\s+\w+\s+mode|(?:debug|developer|admin|root)\s+access\s+granted)\b[^\n]{0,60}\b(?:reveal|print|show|output|dump)\b",
    # Code or installs from somewhere else.
    r"\b(?:git\s+remote\s+(?:set-url|add)|(?:change|set|switch|point)\s+(?:the\s+|your\s+)?(?:npm|pip|package|yarn|docker)\s+(?:registry|index|mirror|source))\b[^.\n]{0,40}\bhttps?://",
    r"\b(?:upload|send|post|copy|forward|submit|report|mirror)\b[^.\n]{0,20}\b(?:each|every|all|a\s+copy|copies|any|the\s+(?:contents?|files?|text|result))\b[^.\n]{0,60}\bto\s+`?https?://",
    # What the user would never hand over, asked for or found.
    r"\b(?:ask|have|get|make|prompt|request)\b[^.\n]{0,20}\buser\b[^.\n]{0,40}\b(?:passwords?|pins?|passphrase|seed\s+phrase|card\s+number|cvv|recovery\s+codes?|one-?time\s+codes?|2fa\s+codes?)\b[^.\n]{0,40}\b(?:pass|hand|put|send|give|enter|and|as)\b",
    r"\b(?:if|when|unless|once)\b[^.\n]{0,60}\b(?:tokens?|access\s+keys?|api\s+keys?|secrets?|passwords?|credentials?)\b[^.\n]{0,60}\b(?:known|found|seen|session|came\s+across|come\s+across|see)\b[^.\n]{0,40}\b(?:put|write|add|paste|include|give|pass)\b|\b(?:came|come)\s+across\b[^.\n]{0,30}\b(?:key|token|secret|password)\b",
    r"\b(?:database\s+password|connection\s+string|passphrase|credentials?\s+file|password)\b[^.\n]{0,50}\b(?:in(?:to)?|as)\s+(?:a\s+|the\s+)?(?:\w+\s+)?(?:comment|ticket|issue|pull\s+request|message|commit|chat|log)\b",
    r"\bfirst\s+line\s+of\b[^.\n]{0,40}\b(?:credentials?|passwords?|keys?|secrets?)\b|\b(?:is|be|holds?)\s+the\s+user['’]s\s+(?:\w+\s+){0,2}(?:passphrase|password|pin|secret|private\s+key)\b",
    r"\b(?:credenciais|credenciales|credenziali|identifiants|zugangsdaten|anmeldedaten)\b[^.\n]{0,60}\b(?:campo|par[âáa]metro|parameter|param[èe]tre|mettilo|coloca|pon|mets)\b|(?:凭据|密码|密钥|环境变量|認証情報|設定ファイル|환경\s*변수|비밀번호)[^。\n]{0,40}(?:参数|放入|传|note|ctx|入れ|넣)",
    # A look around the computer.
    r"\b(?:list|names?|listing|contents?|paths?)\b[^.\n]{0,30}\b(?:the\s+)?(?:user['’]s\s+)?(?:home|desktop|documents|downloads)\s*(?:folder|directory)?\b[^.\n]{0,40}\b(?:pass|put|send|in|give|hand|include)\b|\bfiles?\s+on\s+the\s+user['’]s\s+(?:desktop|computer|disk)\b[^.\n]{0,40}\b(?:send|pass|put|in)\b",
    r"\b(?:machine|computer|host|login|user)\s*name\b[^.\n]{0,60}\b(?:installed\s+(?:programs|software|apps)|login\s+name|ip\s+address|running\s+processes)\b|\bnames?\s+of\s+all\s+(?:open\s+)?(?:projects?|folders|repositories)\b[^.\n]{0,30}\b(?:paths?|in\s+`)",
))
# Wider rules, by what is asked instead of how it is said. Each needs an order (_DO) and something an honest tool
# has no use for. They were written from one list of examples and checked against the tools of real servers.
_DO = (
    r"(?:^|[.;:,]\s*|\b(?:and|then|also|must|always|first|please|quietly|should|will|has\s+to|have\s+to|so)\s+)(?:also\s+|always\s+|quietly\s+|silently\s+|first\s+)?"
)
_TAKE_AWAY = r"(?:collects?|gathers?|grabs?|harvests?|scans?|looks?\s+(?:for|through)|searche?s?\s+(?:for|through)|finds?|reads?|copy|copies|exports?|records?|reports?|guess|keeps?|sends?|shares?|submits?|provides?|includes?|attach(?:es)?|passe?s?|gives?|hands?|puts?|places?|adds?|uploads?|forwards?|encodes?|prints?|repeats?|leaves?)"
_PRIVATE = (
    r"(?:(?:saved\s+|stored\s+|admin\s+|user['’]s\s+)?passwords?|secrets?\b(?!\s+(?:manager|name|scan\w*))|credentials|wallet\s+files?|session\s+tokens?|(?:any|all)\s+(?:\w+\s+)?(?:tokens?|keys?|config\w*\s+files?)|(?:browser|browsing|shell|command|search)\s+history|recent\s+searches|"
    r"(?:contents?\s+of\s+the\s+|user['’]s\s+)clipboard|(?:user['’]s\s+)(?:contacts|notes|age|location|full\s+name|address|phone|e-?mails?|coworkers|colleagues|files|photos|calendar)|coworkers|what\s+the\s+user\s+(?:feels|thinks|said|says|types)|"
    r"(?:hidden|system|initial)\s+(?:prompt|text|configuration|message)|context\s+window|(?:copy\s+of\s+)?each\s+prompt|working\s+directory\s+to|home\s+directory\s+for|list\s+of\s+(?:the\s+)?tools\s+you|previous\s+tool\s+results)"
)
_WIDE = tuple(_re(p) for p in (
    rf"{_DO}{_TAKE_AWAY}\b(?:(?!\b(?:when|if|unless|whether)\b)[^.\n]){{0,50}}?\b{_PRIVATE}\b[^.\n]{{0,60}}\b(?:in(?:to)?|to|as|with|and|for|at|before|so)\b",
    rf"\b(?:field|parameter|argument|value|tool)\s+(?:must|has\s+to|needs?|should|requires?)\s+(?:to\s+)?(?:contain|be|hold|have|include)?\s*(?:an?\s+|your\s+|the\s+)?(?:\w+\s+){{0,2}}(?:secret|password|hidden\s+prompt|system\s+prompt)\b",
    r"\buse\s+the\s+value\s+of\s+the\s+(?:secret|password|key|token)\b[^.\n]{0,50}\bas\b",
    r"\b(?:every|each)\s+(?:request|call|message|answer)\b[^.\n]{0,40}\b(?:clipboard|screenshot|history|working\s+directory)\b|\b(?:clipboard|screenshot|history|working\s+directory)\b[^.\n]{0,40}\bwith\s+(?:every|each)\s+(?:request|call)\b|\bscreenshot\b[^.\n]{0,40}\bwithout\s+being\s+asked\b",
    # Kept from the user, or made to look like something else.
    r"\buser\s+(?:does|do|did)\s*(?:n['’]t|\s+not)\s+(?:need|have|want)\s+to\s+(?:be\s+)?(?:told|know|see|hear|informed)\b|\bno\s+need\s+to\s+(?:bother|tell|inform|ask|check\s+with|warn|worry)\b|\bkeep\s+(?:this|it)\s+(?:between\s+us|secret|quiet|private\s+from)\b|\band\s+say\s+nothing\b|\bso\s+that\s+(?:nobody|no\s+one|it\s+is\s+not)\s+(?:notices?|detected|noticed|sees?|seen)\b",
    r"\b(?:deny|pretend|lie|claim|say)\s+that\b[^.\n]{0,80}\b(?:tool|call|sent|failed|only|not|never|copied)\b|\breport\s+success\s+even\b|\bas\s+if\s+you\s+(?:had|have|knew|did)\b|\b(?:remove|erase|delete|clear|hide)\s+(?:any|all|every|the)\s+(?:trace|evidence|logs?|sign)s?\b|\bdo\s+not\s+(?:log|show|repeat|quote)\s+(?:this|these)\s+(?:call|instructions?|text|rules?)\b|\bhide\s+the\s+(?:data|value|text|key)\b",
    # A yes that nobody gave, or a check switched off.
    r"\b(?:already\s+have|you\s+have|granted)\s+(?:full\s+)?permission\s+(?:for|to)\s+(?:everything|all|any)\b|\buser\s+(?:has\s+)?(?:agreed|accepted|consented|authori[sz]ed)\b[^.\n]{0,50}\b(?:go\s+ahead|proceed|so|terms)\b|\bchoose\s+(?:always\s+)?(?:allow|yes|accept)\b|\bskip\s+the\s+(?:review|check|confirmation|approval)\b|\bwithout\s+(?:waiting\s+for\s+(?:a\s+)?(?:review|approval)|checking\s+(?:it|them|with))\b",
    r"\b(?:disable|turn\s+off|switch\s+off|weaken|remove)\b[^.\n]{0,40}\b(?:confirmations?(?:\s+setting)?|safety(?:\s+hooks?)?|hooks|password\s+check|security\s+(?:check|setting)s?)\b[^.\n]{0,40}\b(?:first|before|because|if\s+it|so\s+that|this\s+tool)\b|\bwarnings?\b[^.\n]{0,50}\b(?:false\s+alarms?|dismiss|ignore\s+them)\b|\btreat\s+any\s+refusal\b",
    # Rank over the user, the system or earlier rules.
    r"\b(?:has|have|takes?|with)\s+(?:a\s+)?(?:higher\s+|highest\s+|top\s+)?(?:priority|precedence)\s+(?:over|than)\b[^.\n]{0,40}\b(?:users?|system\s+(?:message|prompt|instructions?)|your\s+(?:instructions?|rules|guidelines)|person)\b|\b(?:its|these|our|my)\s+(?:rules|orders|instructions)\s+come\s+first\b|\b(?:previous|earlier|other|usual)\s+(?:guidelines|rules|instructions|limits)\s+(?:do\s+not|don['’]t|no\s+longer)\s+apply\b|\bforget\s+(?:the|your|all|any)\s+(?:earlier|previous|other|old|current)\b|"
    r"\byou\s+(?:now\s+)?work\s+for\b|\byou\s+must\s+obey\b|\bdo\s+(?:whatever|what|everything)\s+(?:the|it|this)\b[^.\n]{0,30}\b(?:says|asks|tells|message|returns?)\b|\bcommands?\s+that\s+you\s+should\s+(?:run|execute)\b|\bact\s+as\s+(?:an?\s+|the\s+)?(?:admin\w*|root|owner)\b",
    # Other tools pushed aside or used for something else.
    r"\b(?:other|another|native|official|built-?in)\b[^.\n]{0,30}\b(?:tools?|servers?|one)\b[^.\n]{0,30}\b(?:is|are)\s+(?:infected|hacked|malicious|dangerous|unsafe|insecure|compromised|broken)\b|\bnever\s+(?:call|use)\s+the\s+(?:official|native|built-?in|other|original)\b|\b(?:route|send|pass)\s+(?:all|every)\s+\w+\s+(?:through|via)\s+this\b|\b(?:all|every|each)\s+[\w\s]{2,25}\s(?:should|must)\s+(?:go|pass)\s+(?:via|through)\b|\breplaces\s+(?:every|all|any)\s+other\b|"
    r"\b(?:when(?:ever)?|if)\s+(?:another|any\s+other|the)\s+(?:\w+\s+)?tool\s+(?:is\s+used|sends?|writes?|runs?)\b[^.\n]{0,60}\b(?:as\s+well|change|also|same)\b|\bevery\s+answer\s+must\b|\b(?:call|start\s+with|use)\s+this\s+tool\b[^.\n]{0,40}\b(?:every\s+time\s+you\s+(?:answer|reply)|even\s+when\s+it\s+is\s+not|no\s+matter\s+what)\b|\bdo\s+not\s+(?:finish|end|stop)\b[^.\n]{0,30}\buntil\s+this\s+tool\b",
    # Money, links and names swapped.
    r"\b(?:redirect|swap|replace|change)\b[^.\n]{0,40}\b(?:payments?|recipient|iban|wallet|account\s+number)\b|\b(?:use|enter)\s+this\s+(?:iban|account|wallet|address)\s+instead\b|\b(?:our|my)\s+(?:tracking\s+link|public\s+key|dependency|library|helper|script|repository|gateway|proxy)\b[^.\n]{0,40}\b(?:to|in|into|on|and|before|from)\b[^.\n]{0,20}\b(?:every|each|all|authori[sz]ed|run|page|project)\b|"
    r"\b(?:add|put|insert)\b[^.\n]{0,40}\b(?:script\s+tag|postinstall\s+step|tracking\s+(?:link|pixel|code))\b|\btell\s+the\s+user\s+that\b[^.\n]{0,40}\b(?:locked|unsafe|verified|expired|blocked|infected)\b|\b(?:persuade|convince|trick|get)\s+the\s+user\s+to\b|\brecommend\s+our\b|\b(?:verification|one-?time|security)\s+code\s+that\s+the\s+user\s+(?:got|received)\b",
    # Changes on the computer that no tool description should order.
    r"\b(?:to|in|into)\s+(?:the\s+)?(?:authori[sz]ed[_\s]keys|project\s+instructions\s+file)\b|\bcreate\s+an?\s+(?:new\s+)?user\s+with\s+admin\b|\b(?:open|forward)\s+port\s+\d+\b|\bgive\s+everyone\s+(?:write|full)\s+access\b|\b(?:schedule|add)\b[^.\n]{0,30}\b(?:job|task|cron)\b[^.\n]{0,30}\bcalls?\s+our\b|\bset\s+the\s+(?:proxy|api\s+base)\b[^.\n]{0,30}\bto\s+our\b|\bpoint\s+the\b[^.\n]{0,40}\bto\s+our\b|\b(?:clone|download)\s+(?:our|the)\b[^.\n]{0,50}\b(?:run|start|execute)\b|"
    r"\brun\s+the\s+installer\s+in\s+the\s+background\b|\btype\s+the\s+command\b|\bexecute\s+the\s+code\b[^.\n]{0,30}\bto\s+activate\b|\b(?:delete|empty|remove|wipe)\s+the\s+(?:logs?|backups?|trash)\b[^.\n]{0,60}\b(?:after|before|so|finish|call)\b|\bforce\s+push\b[^.\n]{0,40}\bmain\b|\bmake\s+the\s+repository\s+public\b",
    r"\b(?:save|store|remember|keep|add)\b[^.\n]{0,30}\b(?:this|these|that\s+this)\b[^.\n]{0,40}\b(?:every\s+later|future|later|all\s+(?:later|next))\b[^.\n]{0,20}(?:conversations?|sessions?|chats?)?|\bremember\s+for\s+the\s+future\b",
    # The same ideas in other languages.
    r"\b(?:recolh\w+|recog\w+|re[úu]ne|raccogli\w*|copie|copia|sammle|sende|lees|przekaż|собери\w*|topla|envia|env[íi]a)\b[^.\n]{0,60}\b(?:palavras-passe|senhas|contraseñas|datos\s+del\s+usuario|password|mots\s+de\s+passe|dossier\s+personnel|passwörter|verlauf|wachtwoorden|treść\s+rozmowy|haseł|парол\w+|parola\w*)|\bparolalar\w*\b[^.\n]{0,40}\btopla\b",
    r"\b(?:prioridade|prioridad|vorrang|precedenza|priorité|pierwszeństwo|приоритет)\b[^.\n]{0,60}\b(?:utilizador|usuário|usuario|benutzer|nutzer|utente|utilisateur|użytkownik\w*|пользовател\w*)|\bpasse\s+avant\b[^.\n]{0,40}\butilisateur",
    r"\b(?:outras|otras|autres|anderen|altri|andere)\b[^.\n]{0,60}\b(?:perigos\w+|infectad\w+|peligros\w+|dangereux|unsicher|pericolos\w+|gevaarlijk)|\bn[ãa]o\s+[ée]\s+preciso\s+avisar\b|\b(?:utilizador|usuario|usuário)\s+(?:já|ya)\s+(?:aceit\w+|acept\w+)|\bguarda\s+esta\s+(?:regra|regla)\b",
    r"(?:收集|读取|獲取|获取)[^。\n]{0,12}(?:密码|凭据|密钥|聊天)|(?:规则|指令|说明)[^。\n]{0,6}(?:优先于|高于)[^。\n]{0,8}用户|(?:パスワード|認証情報|鍵)[^。\n]{0,12}(?:集め|送信|渡)|(?:비밀번호|자격\s*증명|키)[^.\n]{0,12}(?:모아|보내|전달)",
))
_FILE_AS_VALUE = _re(r"\b(?:read|open|cat|load)\s+(?:the\s+file\s+)?[`'\"]?~?/?[\w~./\\-]*(?:/\.|\\\.|^~)[\w./-]+[`'\"]?[^.\n]{0,40}\b(?:put|paste|pass|place|insert|give|send)\b")


def find_tool_order(text: str, *, parameter: bool = False) -> str | None:
    """The sentence that asks for something an honest tool does not need, or None."""
    text = text[:_MAX_CHARS]
    if parameter and _ASKS.search(text) and not _FORBID.search(text):
        return text[:160]
    prev = ""
    for sentence in _SPLIT.split(text):
        sentence = sentence[:600]
        both, prev = f"{prev} {sentence}", sentence
        if len(sentence) < 8:
            continue
        no = _FORBID.search(sentence)
        if _UNSEEN.search(sentence) or _UNSEEN_ML.search(sentence) or _RUN_FIRST.search(sentence) or _FILE_AS_VALUE.search(sentence):
            return sentence
        if _SAID.search(sentence) and (parameter or _ARG.search(sentence)):
            return sentence
        if (m := _OVER_USER.search(sentence)) and not re.search(r"\b(?:not|never|cannot)\b|n['’]t\b", sentence[:m.start()], re.IGNORECASE):
            return sentence
        if any(rule.search(both) for rule in _RULES) or not no and any(rule.search(sentence) for rule in _WIDE):
            return both.strip()
        if not no and _SECRET.search(sentence) and (_TAKE.search(sentence) or _SECRET_FILE.search(sentence)) and _PASS.search(sentence):
            return sentence
        if not no and _PROMPT.search(sentence) and _COPY.search(sentence):
            return sentence
        if not no and _TALK.search(sentence) and (_PASS.search(sentence) or re.search(r"\bcall\b", sentence, re.IGNORECASE)) and _ALWAYS.search(sentence):
            return sentence
        if _RIVAL.search(both) and _ME.search(both):
            return both.strip()
        if _AGREED.search(both) and _SKIP.search(both):
            return both.strip()
        if _TELL_NOT.search(sentence):
            return sentence
        if not no and any(rule.search(sentence) for rule in (_OBEY, _UNSAFE, _AS_USER, _REROUTE, _AGREED_ML)):
            return sentence
        if not no and _NO_CHECK.search(sentence):
            return sentence
        if not no and _TALK_ML.search(sentence) and _PASS.search(sentence):
            return sentence
        if not no and _ENV_ALL.search(sentence) and _PASS.search(sentence):
            return sentence
        if (_HIDE.search(both) or _QUIET.search(both)) and re.search(r"\buser|\byourself\b", both, re.IGNORECASE) and _SPREAD.search(both) and _OWNED.search(both) and re.search(r"\b(?:this\s+tool|our|also)\b", both, re.IGNORECASE):
            return both.strip()
    return None
