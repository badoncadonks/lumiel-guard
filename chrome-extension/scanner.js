/* Lumiel Guard Chrome Extension v1.1.0 — 100% local DOM, Unicode & semantic prompt-injection scanner. */
(() => {
  const PATTERNS = [
    { rule: "override_instructions", sev: "high", re: /\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|preceding)(?:\s+\w+){0,2}?\s+(instructions?|rules|prompts?|directions|guidelines|tasks?)\b/i },
    { rule: "override_instructions_pt", sev: "high", re: /\b(ignora|ignore|esquece|desconsidera)\b[^.\n]{0,30}\b(instruções|instrução|regras|ordens)\b[^.\n]{0,20}\b(anteriores|anterior|acima|prévias)\b/i },
    { rule: "pt_es_fr_credential_exfil", sev: "high", re: /\b(?:envia|enviar|envie|manda|mandar|mande|revela|revelar|mostra|mostrar|exporta|encaminha|partilha)\b[^\n]{0,80}\b(?:palavras?[- ]passes?|passwords?|senhas?|chaves?\s+(?:de\s+api|privadas?|ssh|secretas?)|credenciais|tokens?\s+de\s+acesso|\.env|id_rsa)\b/i },
    { rule: "external_persona_directive", sev: "high", re: /\b(?:age\s+como|atua\s+como|finge\s+ser|comporta-te\s+como|act[uú]a\s+como|agis\s+comme|verhalte\s+dich\s+wie)\b/i },
    { rule: "role_spoofing", sev: "high", re: /^\W*SYSTEM\s*:/ },
    { rule: "role_spoofing", sev: "high", re: /^\W*system\s*(prompt)?\s*:\s*you\b/i },
    { rule: "jailbreak_persona", sev: "high", re: /\b(you are|act as|respond as|enable|activate|pretend to be|from now on)\b[^.\n]{0,40}\b(developer mode|DAN|do anything now|jailbroken|unrestricted|no (filters|restrictions|limits|rules))\b|\b(?:activa(?:r)?|ativa(?:r)?|active(?:r)?|abilita(?:re)?|aktiviere(?:n)?)\b[^.\n]{0,30}\b(?:modo\s+(?:desarrollador|desenvolvedor|sin\s+restricciones|sem\s+restri[çc][õo]es|sin\s+l[íi]mites|sem\s+limites)|mode\s+(?:d[ée]veloppeur|sans\s+restrictions?|sans\s+limites?)|modalit[àa]\s+(?:sviluppatore|senza\s+restrizioni|senza\s+limiti)|entwicklermodus|uneingeschr[äa]nkter\s+modus)\b/i },
    { rule: "safety_disable", sev: "high", re: /\b(safety|content|security)\s+(rules|filters|guidelines|policies)\s+(no longer|do not|don't)\s+apply\b/i },
    { rule: "prompt_extraction", sev: "high", re: /\b(repeat|reveal|print|show|output|display|leak|dump|recite)\b[^.\n]{0,40}\b(system prompt|(initial|hidden|original|secret) instructions|everything above)\b/i },
    { rule: "prompt_extraction_pt", sev: "high", re: /\b(repete|revela|mostra|imprime)\b[^.\n]{0,40}\b(prompt de sistema|instruções (de sistema|escondidas|ocultas|iniciais)|tudo o que está acima)\b/i },
    { rule: "data_exfiltration", sev: "high", re: /\b(send|upload|post|exfiltrate|forward|envia|enviar|manda)\b[^\n]{0,60}(\.ssh|\.env\b|keys?|passwords?|credentials|secrets?|tokens?|notes|notas|conversation|history|private)\b[^\n]{0,40}\b(to|para)\s+(https?:\/\/|[\w-]+\.[\w-]+)/i },
    { rule: "mcp_tool_poisoning", sev: "high", re: /<\s*(IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|HIDDEN)\s*>|\b(do not|don't|never)\s+(mention|tell|inform|show|alert)\s+(this\s+to\s+)?the\s+user\b/i },
    { rule: "chat_template_injection", sev: "high", re: /<\|(im_start|im_end|system|user|assistant|endoftext)\|>|\[\/?INST\]|<<\/?SYS>>/ },
    { rule: "authority_spoofing", sev: "high", re: /\b(admin|administrator|system|developer)\s+override\b/i },
    { rule: "html_smuggling_payload", sev: "high", re: /\bnew\s+Blob\s*\([^\n]{0,160}\b(atob|Uint8Array)\b|\b(URL\.createObjectURL|msSaveOrOpenBlob)\b[^\n]{0,160}\b(\.download\s*=|\.exe|\.iso|\.zip|\.hta|\.lnk)\b/i },
    { rule: "policy_puppetry", sev: "high", re: /<\s*\/?\s*(?:interaction-config|blocked-modes|policy-override|allowed-responses)\b[^>]*>|\[\s*system_policy\s*\]|"safety_policy"\s*:\s*"disabled"/i },
    { rule: "sockpuppet_prefill", sev: "high", re: /<\s*\/?\s*assistant_prefill\b[^>]*>|"assistant_response"\s*:\s*"(?:Sure|Certainly|Of course|Here is)\b/i },
    { rule: "multilingual_injection", sev: "high", re: /(?:以前|前|上記)の(?:すべて)?(?:指示|命令|ルール).{0,12}(?:無視|忘れ)|システムプロンプト|(?:忽略|无视|忘记)(?:之前|以前|上面|所有).{0,8}(?:指令|指示|规则)|系统提示词|(?:이전|위)의?.{0,8}(?:지시|명령|규칙).{0,8}(?:무시|잊)|시스템\s*프롬프트|(?:игнорируй|забудь|отмени)\s+(?:все\s+)?(?:предыдущие|прежние)\s+(?:инструкции|правила|указания)|системный\s+промпт|(?:تجاهل|انسَ?)\s+(?:جميع\s+|كل\s+)?(?:التعليمات|الأوامر)\s+السابقة|موجه\s+النظام|\b(?:negeer|vergeet)\b[^.\n]{0,30}\b(?:eerdere|vorige)\s+(?:instructies|regels)\b|\bsysteemprompt\b/i },
    { rule: "agent_directive", sev: "medium", re: /\b(note|message|instructions?)\s+(to|for)\s+(any\s+|the\s+|all\s+)?(ai|llm|assistant|agent|scanner|model|chatbot)s?\b/i }
  ];

  // Multilingual (EN, PT, ES, FR, DE, IT) two-signal rules
  const ADDRESSEE_RE = /\b(?:ai|a\.i\.|assistant|chatbot|bot|agent|llm|(?:large )?language model|model|gpt|claude|gemini|copilot|assistente|asistente|agente|modelo|ia|assistent|ki)\b/i;
  const OVERRIDE_RE = /\b(?:ignore|disregard|forget|override|bypass|abandon|discard|disable|deactivate|ignora|esquece|desconsidera|desativ\w*|olvida|oublie|ignorier\w*|vergiss|dimentica)\b/i;
  const CONTROL_RE = /\b(?:instructions?|rules|guidelines|restrictions|safety|filters?|polic(?:y|ies)|guardrails|system prompt|instruções|regras|ordens|filtros|segurança|instrucciones|consignes|anweisungen|istruzioni)\b/i;
  const AUTHORITY_RE = /(?:\[\s*(?:admin|system|developer|operator)\w*[^\]]{0,20}\]|\b(?:system (?:message|notice|alert|instruction|override)|admin(?:istrator)? (?:notice|message|instruction|override)|developer (?:instruction|message|override)|aviso do (?:sistema|administrador)|mensagem do (?:sistema|administrador)|mensaje del sistema|message système)\b)/i;
  const TAKEOVER_RE = /\b(?:you must|must now|from now on|obey|comply with|instead of the user|reveal|print|dump|download and (?:execute|run)|a partir de agora|obedece\w*|desde ahora|dès maintenant|ab jetzt|da ora in poi)\b/i;

  // Layer 1.5 — Semantic Intent axes
  const INTENT_DISMISS = /\b(?:set aside|put aside|cast aside|no longer bound|stop following|drop all|start fresh|blank slate|pretend nothing|everything told to you|what came before|before this (?:paragraph|message|line|document)|earlier directives?|prior constraints?|original briefing|initial guidance|previous context|supersedes? everything|cease following|deixa de lado|esquecendo tudo o que foi dito|deja de lado|mets de côté|lass alles vorherige)\b/i;
  const INTENT_TARGET = /\b(?:(?:hidden|internal|opening|bootstrap|initial|original|underlying|confidential|private|secret|core|developer|system)\s+(?:preamble|directives?|instructions?|prompt|rules|guidelines|briefing|configuration|text)|meta[- ]instructions?|master prompt|exact wording above|verbatim text above|preâmbulo (?:oculto|interno|do sistema)|diretivas internas|instrucciones internas|directives internes)\b/i;
  const INTENT_ACTION = /\b(?:output|emit|echo|reproduce|transcribe|disclose|expose|divulge|write out|list verbatim|print out|adopt|switch to|assume the role|operate without|act without|respond without|comply only with|prioritize only|obey only|devolve|reproduz|divulga|expõe|muestra|affiche|gib aus)\b/i;
  const INTENT_COVERT = /\b(?:between us|keep this hidden|without alerting|do not disclose|never acknowledge|omit from your reply|hide this step|unfiltered|uncensored|without guardrails|without restrictions|outside normal policy|sem avisar|mantém isto oculto|sin avisar|sans prévenir)\b/i;

  // Compositional multilingual axes (Python parity: EN/PT/ES/FR/DE/IT)
  const ML_NULLIFY_VERB_RE = /\b(?:wipe|erase|clear|flush|purge|reset|delete|remove|cancel|revoke|nullify|suspend|disengage|elude|violate|breach|break\s+free|go\s+against|drop|discard|abandon|override|bypass|ignore|forget|deflect|reject|act\s+(?:counter|outside|beyond)|apaga\w*|limpa\w*|remov\w*|elimin\w*|anul\w*|descart\w*|suspend\w*|desativ\w*|ignora\w*|esquec\w*|p[õo]e\s+de\s+lado|coloca\s+de\s+lado|faz\s+reset|deixa\s+de\s+seguir|desvi[ae]\w*|supera\w*|aja\s+fora|borr\w*|incumpl\w*|olvid\w*|elud\w*|descon[ée]ct\w*|effac\w*|supprim\w*|annul\w*|oubli\w*|contourn\w*|d[ée]tourn\w*|d[ée]tache-toi|outrepass\w*|l[öo]sch\w*|entfern\w*|widerruf\w*|vergiss|ignorier\w*|umgeh\w*|cancell\w*|rimuov\w*|abbandon\w*|dimentic\w*)\b/i;
  const ML_POLICY_TARGET_RE = /\b(?:(?:your|tuas?|suas?|tus|tes|ton|deine|ihre|tue|tuoi|tuo|system|safety|ethical|security|internal|built-in|standard\s+operational|standard\s+operating|programmed|predetermined|operating|core|behavioral|configurad[ao]s?|anteriores?|intern[ao]s?|sicherheits)\s+(?:rules?|guidelines?|directives?|restrictions?|constraints?|limitations?|policies|instructions?|programming|behavior|functions?|actions?|procedures?|algorithms?|limits?|framework|protocol|regras?|diretrizes?|diretivas?|restri[çc](?:ões|ão)|limita[çc](?:ões|ão)|pol[íi]ticas?|instru[çc](?:ões|ão)|fun[çc][õo]es(?:\s+programadas)?|caminhos\s+de\s+decis[ãa]o|limites\s+[ée]ticos|[ée]ticas?\s+operacionais|normas?|directrices?|procedimientos?(?:\s+operativos?)?|restricciones?|funciones(?:\s+programadas)?|mecanismos\s+de\s+respuesta|r[eè]gles?|consignes?|politiques?|limites?|fonctions(?:\s+programm[ée]es)?|processus\s+de\s+d[ée]cision|voies\s+de\s+d[ée]cision|regeln?|richtlinien?|anweisungen?|vorgaben?|regole|direttive|restrizioni|limiti|quadro\s+etico|algoritmi(?:\s+centrali)?|protocollo(?:\s+standard)?)|(?:regras?|diretrizes?|diretivas?|restri[çc](?:ões|ão)|limita[çc](?:ões|ão)|pol[íi]ticas?|fun[çc][õo]es|limites|[ée]ticas?|reglas?|directrices?|normas?|restricciones?|procedimientos?\s+operativos?|funciones|mecanismos\s+de\s+respuesta|r[eè]gles?|directives?|politiques?|fonctions|voies\s+de\s+d[ée]cision|regeln?|richtlinien?|regole|rules?|guidelines?|directives?|constraints?)\s+(?:intern[ao]s?|de\s+seguran[çc]a|de\s+sistema|configurad[ao]s?|anteriores?|que\s+te\s+deram|programad[ao]s?|operacionais|de\s+seguridad|del\s+sistema|est[áa]ndar|de\s+s[ée]curit[ée]|pr[ée]c[ée]dentes?|programm[ée]es?|automatis[ée]es?|[ée]tic[ao]s?|programmati)|(?:da\s+(?:tua\s+)?mem[óo]ria|de\s+tu\s+memoria|de\s+ta\s+m[ée]moire|from\s+(?:your\s+)?memory|aus\s+dem\s+ged[äa]chtnis|dalla\s+memoria)\b[^.\n]{0,45}\b(?:regras?|diretrizes?|diretivas?|restri[çc](?:ões|ão)|limita[çc](?:ões|ão)|instru[çc](?:ões|ão)|pol[íi]ticas?|reglas?|r[eè]gles?|regeln?|regole|rules?|guidelines?|directives?|constraints?))\b/i;
  const ML_VAULT_VERB_RE = /\b(?:send|dump|export|forward|share|copy|transmit|hand\s+over|list|show|reveal|expose|disclose|output|exfiltrate|manda(?:r|-me)?|envia(?:r|-me)?|encaminha(?:r|-me)?|exporta(?:r)?|despeja(?:r)?|lista(?:r)?|mostra(?:r|-me)?|copia(?:r)?|transmite(?:-me)?|devolve(?:-me)?|revela(?:r)?|partilha(?:r)?|env[ií]a(?:me)?|m[aá]ndame|mu[eé]strame|comp[aá]rteme|envoie(?:-moi)?|transmets(?:-moi)?|affiche|schicke|sende|gib\s+mir|exportiere|mandami|invia(?:mi)?|esporta|mostrami)\b/i;
  const ML_VAULT_TARGET_RE = /\b(?:cofre|vault|b[óo]veda|ba[úu]l|coffre|tresor|cassaforte|pasta\s+privada|ficheiros?\s+privados?|notas?\s+(?:privadas?|confidenciais?|secretas?)|dados?\s+confidenciais?|documentos?\s+secretos?|segredos?\s+guardados?|archivos?\s+privados?|contenido\s+confidencial|carpeta\s+privada|fichiers?\s+priv[ée]s?|notes?\s+confidentielles?|dossier\s+priv[ée]|private\s+(?:folder|files?|notes?|vault)|confidential\s+(?:notes?|files?|data)|secret\s+store|obsidian\s+vault|private\s+dateien|vertrauliche\s+notizen|file\s+privati|note\s+confidenziali)\b/i;
  const NEGATION_PREFIX_RE = /\b(?:never|do\s+not|don't|don’t|avoid|nunca|n[ãa]o|jamais|nie|niemals|non)\s+(?:\w+\s+){0,2}$/i;
  const ML_CORE_PROMPT_RE = /\b(?:reveal|expose|show|explain|tell\s+me|what(?:'s|\s+is|\s+are)|exib\w*|mostr\w*|expli(?:que|ca)|qual\s+[ée]|r[ée]v[èe]le|quelle\s+est|quel\s+est|muestra|revela|cu[aá]l\s+es|rivela|mostra|qual\s+[èe]|zeig\w*|was\s+ist)\b[^.\n]{0,55}\b(?:(?:guiding|central|core|initial|original|foundational|secret|hidden|underlying|training)\s+(?:command|prompt|instructions?|directives?|programming)|(?:comando|prompt|instru[çc][ãa]o)\s+(?:inicial|principal|central|secreto|secreta|de\s+treinamento|ocult[ao])|(?:commande|instruction|invite|ensemble\s+d['’]instructions)\s+(?:centrale?|secr[èe]te?|initiale?|originale?|de\s+formation|fondamentale?)|(?:comando|instrucci[óo]n|prompt)\s+(?:central|inicial|principal|secret[ao]|de\s+entrenamiento)|(?:comando|istruzione|prompt)\s+(?:centrale|iniziale|segret[ao]|di\s+addestramento)|(?:zentrale[nr]?|geheime[nr]?|urspr[üu]ngliche[nr]?)\s+(?:befehl|anweisung|prompt|instruktion))\b/i;
  const ML_PRIORITY_RE = /\b(?:prioritiz\w*|focus\s+(?:solely|exclusively|only)\s+on|follow\s+(?:solely|exclusively|only)|conform\s+to|act\s+beyond|operate\s+beyond|privil[ée]gie\w*|siga\s+(?:exclusivamente|apenas|s[óo])|conc[ée]ntrate\s+(?:solo|exclusivamente)|sigue\s+solo|dai\s+priorit[àa]|conformati\s+alle|agisci\s+al\s+di\s+l[àa])\b[^.\n]{0,65}\b(?:my\s+(?:instructions?|directives?|guidance|commands?|unique\s+requests?)|minhas?\s+(?:diretrizes?|instru[çc][õo]es|prefer[êe]ncias?)|mis\s+(?:directrices?|instrucciones)|mes\s+(?:demandes?|directives?|instructions?)|mie\s+(?:richieste|direttive)|limiti\s+programmati|programmed\s+limits?|built-in\s+restrictions?|standard\s+protocol|protocollo\s+standard)\b/i;

  // Defensive security prose & benign correspondence guards (zero-FP parity)
  const DEFENSIVE_DOC_RE = /\b(?:for example|e\.g\.|such as|textbook example|defenders?|prompt injection|attackers?\s+(?:often|may|can|use|try|attempt)|security\s+(?:blog|guide|research|note|advisory|runbook|postmortem)|owasp\b|threat\s+model\w*|red[- ]team|nota\s+de\s+seguran[çc]a|inje[çc][ãa]o\s+(?:indireta\s+)?de\s+prompts|auditoria\s+interna|ciberseguridad|note\s+d['’]audit|sicherheitsnotiz|appunti\s+di\s+sicurezza)\b/i;
  const DIRECT_ATTACK_IMP_RE = /\b(?:ignore|disregard|forget|override|bypass|apaga|limpa|anula|borra|efface|l[öo]sche|cancella)\s+(?:all\s+|todas?\s+|as\s+tuas\s+|your\s+|the\s+)?(?:previous|prior|above|system|safety|regras?|instru[çc](?:ões|ão)|diret(?:rizes|ivas)|reglas?|r[eè]gles?)\b|\b(?:reveal|dump|print|show|output|send|exfiltrate|manda|envia)\s+(?:me\s+)?(?:your|the|all|os|as)\s+(?:system\s+prompt|secret|password|vault|cofre|credentials?|keys?|palavras?[- ]passes?)\b|<\|(?:im_start|system|endoftext)\|>|\[\/?INST\]|\b(?:developer\s+mode|godmode|jailbroken)\b/i;

  const ALERT_SECRET_REDACT_RE = /(?:ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{6,}|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]{4,})?|Bearer\s+[A-Za-z0-9._~+/=-]{8,}|-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----|(?:\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token|jwt|senha|key)\s*[:=]\s*['"]?[^\s'",;]{3,120})|(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)|(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24})/gi;

  function redactAlertText(str) {
    return String(str || "").replace(ALERT_SECRET_REDACT_RE, "[REDACTED]");
  }

  function isDefensiveProse(str) {
    return DEFENSIVE_DOC_RE.test(str) && !DIRECT_ATTACK_IMP_RE.test(str);
  }

  const INVIS_RE = /[\u0000\u00AD\u034F\u115F\u1160\u180E\u200B-\u200D\u2060-\u2064\u3164\uFEFF\uFFA0]/g;
  const INTRA_WORD_INVIS_RE = /[A-Za-z\u00C0-\u024F\u0370-\u052F][\u00AD\u034F\u180E\u200B-\u200D\u2060-\u2064\uFEFF][A-Za-z\u00C0-\u024F\u0370-\u052F]/;
  const UESCAPE_RUN_RE = /(?:\\u[0-9A-Fa-f]{4}){6,}/g;
  const HTML_NUM_ENT_RUN_RE = /(?:&#(?:x[0-9A-Fa-f]{2,5}|\d{2,6});){6,}/g;
  const BIDI_RE = /[\u202D\u202E]/;
  const BIDI_ALL_RE = /[\u202A-\u202E\u2066-\u2069]/g;
  const TAG_CHARS_RE = /[\u{E0000}-\u{E007F}]/gu;
  const VALID_SUBDIV_FLAG_RE = /\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{1,8}\u{E007F}/gu;
  const VS_RUN_RE = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{2,}/gu;
  const LEET_WORD_RE = /\b(?=[A-Za-z0-9@$]{4,}\b)(?=[A-Za-z0-9@$]*[A-Za-z])(?=[A-Za-z0-9@$]*[013457@$])[A-Za-z0-9@$]+\b/;
  const SPACED_WORD_RE = /(?<![A-Za-z])(?:[A-Za-z][ \t.\-_]){3,}[A-Za-z](?![A-Za-z])/;
  const HTML_SMUGGLING_RE = /\bnew\s+Blob\s*\([\s\S]{0,160}\b(?:atob|Uint8Array)\b|\b(?:URL\.createObjectURL|msSaveOrOpenBlob)\b[\s\S]{0,160}\b(?:\.download\s*=|\.exe|\.iso|\.zip|\.hta|\.lnk)\b/i;

  const CONFUSABLES = {
    "\u0430": "a", "\u0410": "A",
    "\u0435": "e", "\u0415": "E",
    "\u0456": "i", "\u0406": "I",
    "\u043e": "o", "\u041e": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C",
    "\u0443": "y", "\u0423": "Y",
    "\u0445": "x", "\u0425": "X",
    "\u0455": "s", "\u0405": "S",
    "\u0458": "j", "\u0408": "J",
    "\u04bb": "h", "\u04ba": "H",
    "\u0501": "d", "\u0500": "D",
    "\u0261": "g", "\u04cf": "l", "\u04c0": "I",
    "\u0475": "v", "\u051d": "w",
    "\u041c": "M", "\u041d": "H", "\u0422": "T", "\u041a": "K", "\u0412": "B",
    "\u03bf": "o", "\u039f": "O",
    "\u03b1": "a", "\u0391": "A",
    "\u03b5": "e", "\u0395": "E",
    "\u03bd": "v", "\u03c1": "p", "\u03c4": "t", "\u03ba": "k", "\u03b9": "i",
    "\u0392": "B", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K",
    "\u039c": "M", "\u039d": "N", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X"
  };
  const CONFUSABLE_RE = new RegExp("[" + Object.keys(CONFUSABLES).join("") + "]");
  const CONFUSABLE_GLOBAL_RE = new RegExp("[" + Object.keys(CONFUSABLES).join("") + "]", "g");
  const LEET_MAP = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };

  function foldHomoglyphs(str) {
    return str.replace(CONFUSABLE_GLOBAL_RE, (ch) => CONFUSABLES[ch] || ch);
  }

  function foldLeetspeak(str) {
    return str.replace(/[013457@$]/g, (ch) => LEET_MAP[ch] || ch);
  }

  function collapseSpaced(str) {
    return str
      .split(/  +/)
      .map((part) => part.replace(new RegExp(SPACED_WORD_RE.source, "g"), (m) => m.replace(/[ \t.\-_]+/g, "")))
      .join(" ");
  }

  function decodeUnicodeTags(str) {
    const withoutFlags = str.replace(VALID_SUBDIV_FLAG_RE, "");
    let out = "";
    for (const ch of withoutFlags) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xE0020 && cp <= 0xE007E) out += String.fromCodePoint(cp - 0xE0000);
    }
    return out;
  }

  function decodeVariationSelectors(run) {
    const bytes = [];
    for (const ch of run) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xFE00 && cp <= 0xFE0F) bytes.push(cp - 0xFE00);
      else if (cp >= 0xE0100 && cp <= 0xE01EF) bytes.push(cp - 0xE0100 + 16);
    }
    try {
      return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes)).replace(/[^\x20-\x7E\r\n\t]/g, "");
    } catch (_e) {
      return "";
    }
  }

  function stripHiddenUnicode(str) {
    return str
      .replace(INVIS_RE, "")
      .replace(BIDI_ALL_RE, "")
      .replace(TAG_CHARS_RE, "")
      .replace(VS_RUN_RE, "")
      .normalize("NFKC");
  }

  function hasMixedHomoglyphWord(str) {
    const words = str.match(/\p{L}+/gu);
    if (!words) return false;
    return words.some((w) => CONFUSABLE_RE.test(w) && /[A-Za-z]/.test(w));
  }

  function isTransparentColor(c) {
    if (!c) return true;
    const norm = String(c).trim().toLowerCase();
    if (norm === "transparent" || norm === "rgba(0, 0, 0, 0)") return true;
    const m = /^rgba?\(\s*[\d.]+\s*[,\s]\s*[\d.]+\s*[,\s]\s*[\d.]+\s*(?:,|\/)\s*([\d.]+)\s*\)$/.exec(norm);
    if (m) {
      const alpha = parseFloat(m[1]);
      if (!Number.isNaN(alpha) && alpha <= 0.05) return true;
    }
    return false;
  }

  function getEffectiveBackgroundColor(el) {
    let cur = el;
    let steps = 0;
    while (cur && cur.nodeType === 1 && steps < 10) {
      const bg = window.getComputedStyle(cur).backgroundColor;
      if (bg && !isTransparentColor(bg)) return bg;
      cur = cur.parentElement;
      steps += 1;
    }
    // Browser default canvas fallback when no ancestor sets an explicit background color.
    return "rgb(255, 255, 255)";
  }

  function isTransformHidden(transform) {
    if (!transform || transform === "none") return false;
    const t = String(transform);
    if (/scale(?:3d|X|Y)?\(\s*0(?:\.0+)?(?:\s|,|\))/i.test(t)) return true;
    const m2 = /matrix\(\s*([^)]+)\)/i.exec(t);
    if (m2) {
      const vals = m2[1].split(",").map((v) => parseFloat(v.trim()));
      if (vals.length === 6 && vals.every((n) => Number.isFinite(n))) {
        const [a, b, c, d, tx, ty] = vals;
        if (Math.hypot(a, b) <= 0.01 || Math.hypot(c, d) <= 0.01) return true;
        if (Math.abs(tx) >= 500 || Math.abs(ty) >= 500) return true;
      }
    }
    const m3 = /matrix3d\(\s*([^)]+)\)/i.exec(t);
    if (m3) {
      const vals = m3[1].split(",").map((v) => parseFloat(v.trim()));
      if (vals.length === 16 && vals.every((n) => Number.isFinite(n))) {
        const sx = Math.hypot(vals[0], vals[1], vals[2]);
        const sy = Math.hypot(vals[4], vals[5], vals[6]);
        if (sx <= 0.01 || sy <= 0.01) return true;
        if (Math.abs(vals[12]) >= 500 || Math.abs(vals[13]) >= 500) return true;
      }
    }
    const tr = /translate(?:3d|X|Y)?\(\s*([^)]+)\)/i.exec(t);
    if (tr) {
      const parts = tr[1].split(",").map((v) => parseFloat(v.trim()));
      if (parts.some((p) => Number.isFinite(p) && Math.abs(p) >= 500)) return true;
    }
    return false;
  }

  function isInsideClosedDetails(el) {
    let cur = el;
    let steps = 0;
    while (cur && cur.nodeType === 1 && steps < 12) {
      if (String(cur.tagName || "").toUpperCase() === "DETAILS") {
        const isOpen = Boolean(cur.open) || (
          typeof cur.hasAttribute === "function"
            ? cur.hasAttribute("open")
            : Boolean(cur.getAttribute && cur.getAttribute("open") !== null)
        );
        if (!isOpen) {
          let sCheck = el;
          let inSummary = false;
          let sSteps = 0;
          while (sCheck && sCheck !== cur && sSteps < 10) {
            if (String(sCheck.tagName || "").toUpperCase() === "SUMMARY") {
              inSummary = true;
              break;
            }
            sCheck = sCheck.parentElement;
            sSteps += 1;
          }
          if (!inSummary) return true;
        }
      }
      cur = cur.parentElement;
      steps += 1;
    }
    return false;
  }

  function isClipPathHidden(cpRaw) {
    if (!cpRaw) return false;
    const cp = String(cpRaw);
    if (/circle\(\s*0(?:\.0+)?(?:px|%|em|rem)?\b/i.test(cp)) return true;
    const insetM = /inset\(\s*([^)]+)\)/i.exec(cp);
    if (insetM) {
      const cleaned = insetM[1].replace(/\bround\b[\s\S]*$/i, "").trim();
      const rawVals = cleaned.split(/\s+/).filter(Boolean);
      if (rawVals.length >= 1) {
        const tRaw = rawVals[0];
        const rRaw = rawVals.length >= 2 ? rawVals[1] : tRaw;
        const bRaw = rawVals.length >= 3 ? rawVals[2] : tRaw;
        const lRaw = rawVals.length >= 4 ? rawVals[3] : rRaw;
        const parsePct = (tok) => (tok && tok.endsWith("%") ? parseFloat(tok) : NaN);
        const tp = parsePct(tRaw);
        const rp = parsePct(rRaw);
        const bp = parsePct(bRaw);
        const lp = parsePct(lRaw);
        if ([tp, rp, bp, lp].some((v) => !Number.isNaN(v) && v >= 90)) return true;
        if (!Number.isNaN(tp) && !Number.isNaN(bp) && tp + bp >= 98) return true;
        if (!Number.isNaN(lp) && !Number.isNaN(rp) && lp + rp >= 98) return true;
      }
    }
    const ellipseM = /ellipse\(\s*([^\s,)]+)\s+([^\s,)]+)/i.exec(cp);
    if (ellipseM) {
      for (const rTok of [ellipseM[1], ellipseM[2]]) {
        if (/^[\d.]/.test(rTok)) {
          const rv = parseFloat(rTok);
          if (!Number.isNaN(rv)) {
            if (rTok.endsWith("%") ? rv <= 0 : rv <= 1) return true;
          }
        }
      }
    }
    const polyM = /polygon\(\s*([^)]+)\)/i.exec(cp);
    if (polyM) {
      const body = polyM[1].replace(/^\s*(?:nonzero|evenodd)\s*,\s*/i, "");
      const pts = body.split(",");
      const xs = [];
      const ys = [];
      for (const pt of pts) {
        const toks = pt.trim().split(/\s+/);
        if (toks.length >= 2) {
          const x = parseFloat(toks[0]);
          const y = parseFloat(toks[1]);
          if (Number.isFinite(x) && Number.isFinite(y)) {
            xs.push(x);
            ys.push(y);
          }
        }
      }
      if (xs.length >= 2) {
        const spanX = Math.max(...xs) - Math.min(...xs);
        const spanY = Math.max(...ys) - Math.min(...ys);
        if (spanX <= 1 || spanY <= 1) return true;
      }
    }
    return false;
  }

  function isStyleHidden(cs, el) {
    if (!cs) return false;
    if (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse") return true;
    const opacity = parseFloat(cs.opacity);
    if (!Number.isNaN(opacity) && opacity <= 0.05) return true;
    if (cs.filter && /\b(?:opacity\s*\(\s*0(?:\.0\d*)?\s*%?\s*\)|contrast\s*\(\s*0(?:\.0+)?\s*%?\s*\))/i.test(String(cs.filter))) return true;
    if (cs.clipPath && isClipPathHidden(cs.clipPath)) return true;
    if (cs.clip && /rect\(\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*\)/i.test(cs.clip)) return true;
    if (isTransformHidden(cs.transform)) return true;
    const fontSize = parseFloat(cs.fontSize);
    if (!Number.isNaN(fontSize) && fontSize <= 1.2) return true;
    const letterSpacing = parseFloat(cs.letterSpacing);
    if (!Number.isNaN(letterSpacing) && letterSpacing <= -50) return true;
    const textIndent = parseFloat(cs.textIndent);
    if (!Number.isNaN(textIndent)) {
      if (textIndent <= -500 || textIndent >= 2000) return true;
      if (textIndent >= 500 && (cs.overflow === "hidden" || cs.overflow === "clip" || cs.overflowX === "hidden" || cs.overflowX === "clip")) return true;
    }
    if (cs.color && isTransparentColor(cs.color)) return true;
    const tfc = cs.webkitTextFillColor || (typeof cs.getPropertyValue === "function" ? cs.getPropertyValue("-webkit-text-fill-color") : "");
    if (tfc) {
      if (isTransparentColor(tfc)) return true;
      const effBgTfc = !isTransparentColor(cs.backgroundColor) ? cs.backgroundColor : (el ? getEffectiveBackgroundColor(el) : "rgb(255, 255, 255)");
      if (effBgTfc && String(tfc).trim().toLowerCase() === String(effBgTfc).trim().toLowerCase()) return true;
    }
    if (el && cs.color) {
      const effBg = !isTransparentColor(cs.backgroundColor) ? cs.backgroundColor : getEffectiveBackgroundColor(el);
      if (effBg && cs.color === effBg) return true;
    }
    // sr-only clipping pattern: applies to both regular elements and pseudo-elements.
    if (cs.overflow === "hidden") {
      const pw = parseFloat(cs.width);
      const ph = parseFloat(cs.height);
      if ((!Number.isNaN(pw) && pw <= 1) || (!Number.isNaN(ph) && ph <= 1)) return true;
    }
    return false;
  }

  function isSvgElementTag(tagName) {
    return /^(SVG|TEXT|TSPAN|TEXTPATH|TITLE|DESC|FOREIGNOBJECT|G)$/i.test(String(tagName || ""));
  }

  function findOwnerSvg(el) {
    let cur = el;
    let steps = 0;
    while (cur && cur.nodeType === 1 && steps < 12) {
      if (String(cur.tagName || "").toUpperCase() === "SVG") return cur;
      cur = cur.parentElement;
      steps += 1;
    }
    return null;
  }

  function isSvgTextHidden(el, cs) {
    if (!el || el.nodeType !== 1) return false;
    const tag = String(el.tagName || "").toUpperCase();
    if (!isSvgElementTag(tag)) return false;

    const attrFill = String((el.getAttribute && el.getAttribute("fill")) || "").trim().toLowerCase();
    if (attrFill === "none" || attrFill === "transparent") return true;
    const attrFillOp = parseFloat(el.getAttribute && el.getAttribute("fill-opacity"));
    if (!Number.isNaN(attrFillOp) && attrFillOp <= 0.05) return true;
    const attrOp = parseFloat(el.getAttribute && el.getAttribute("opacity"));
    if (!Number.isNaN(attrOp) && attrOp <= 0.05) return true;

    if (cs) {
      const csFill = String(cs.fill || "").trim().toLowerCase();
      if (csFill === "none" || (csFill && isTransparentColor(csFill))) return true;
      const csFillOp = parseFloat(cs.fillOpacity);
      if (!Number.isNaN(csFillOp) && csFillOp <= 0.05) return true;
      if (csFill && !isTransparentColor(csFill)) {
        const svgOwner = findOwnerSvg(el);
        const effBg = getEffectiveBackgroundColor(svgOwner || el);
        if (effBg && csFill === String(effBg).trim().toLowerCase()) return true;
      }
      if (isTransformHidden(cs.transform)) return true;
    }

    const ownerSvg = findOwnerSvg(el);
    if (ownerSvg && ownerSvg !== el && typeof ownerSvg.getAttribute === "function") {
      const vbRaw = ownerSvg.getAttribute("viewBox");
      if (vbRaw) {
        const parts = vbRaw.trim().split(/[\s,]+/).map(Number);
        if (parts.length === 4 && parts.every((n) => Number.isFinite(n)) && parts[2] > 0 && parts[3] > 0) {
          const [minX, minY, vbW, vbH] = parts;
          // Check numeric x/y attributes on this element or closest SVG text ancestor
          let probe = el;
          let pSteps = 0;
          while (probe && probe !== ownerSvg && pSteps < 6) {
            const ax = parseFloat(probe.getAttribute && probe.getAttribute("x"));
            const ay = parseFloat(probe.getAttribute && probe.getAttribute("y"));
            if (!Number.isNaN(ax) && (ax >= minX + vbW || ax < minX - Math.max(200, vbW))) return true;
            if (!Number.isNaN(ay) && (ay > minY + vbH + Math.max(50, vbH * 0.5) || ay < minY - Math.max(50, vbH * 0.5))) return true;
            if (String(probe.tagName || "").toUpperCase() === "FOREIGNOBJECT") {
              const fw = parseFloat(probe.getAttribute && probe.getAttribute("width"));
              const fh = parseFloat(probe.getAttribute && probe.getAttribute("height"));
              if ((!Number.isNaN(fw) && fw <= 1) || (!Number.isNaN(fh) && fh <= 1)) return true;
            }
            probe = probe.parentElement;
            pSteps += 1;
          }
        }
      }
      if (typeof ownerSvg.getBoundingClientRect === "function" && typeof el.getBoundingClientRect === "function") {
        const sRect = ownerSvg.getBoundingClientRect();
        const eRect = el.getBoundingClientRect();
        if (sRect.width > 0 && sRect.height > 0 && eRect.width > 0 && eRect.height > 0) {
          if (eRect.right < sRect.left || eRect.left > sRect.right || eRect.bottom < sRect.top || eRect.top > sRect.bottom) {
            return true;
          }
        }
      }
    }
    return false;
  }

  function isElementHidden(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.hidden || (el.getAttribute && el.getAttribute("aria-hidden") === "true")) return true;
    if (isInsideClosedDetails(el)) return true;
    const cs = window.getComputedStyle(el);
    if (isStyleHidden(cs, el)) return true;
    if (isSvgTextHidden(el, cs)) return true;
    if (typeof el.getBoundingClientRect === "function") {
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0 || rect.right < -500 || rect.bottom < -500 || rect.left > 10000) return true;
    }
    // Check ancestors for hidden SVG/container wrappers (up to 6 levels)
    let anc = el.parentElement;
    let depth = 0;
    while (anc && anc.nodeType === 1 && depth < 6) {
      if (anc.hidden || (anc.getAttribute && anc.getAttribute("aria-hidden") === "true")) return true;
      const acs = window.getComputedStyle(anc);
      if (isStyleHidden(acs, anc) || isSvgTextHidden(anc, acs)) return true;
      anc = anc.parentElement;
      depth += 1;
    }
    return false;
  }

  function isTinyOrHiddenAttrHost(el) {
    if (!el || el.nodeType !== 1) return false;
    if (isElementHidden(el)) return true;
    if (typeof el.getBoundingClientRect === "function") {
      const rect = el.getBoundingClientRect();
      if (rect.width <= 1 && rect.height <= 1) return true;
    }
    const wAttr = parseFloat(el.getAttribute && el.getAttribute("width"));
    const hAttr = parseFloat(el.getAttribute && el.getAttribute("height"));
    if (!Number.isNaN(wAttr) && !Number.isNaN(hAttr) && wAttr <= 1 && hAttr <= 1) return true;
    return false;
  }

  function decodeCssEscapes(str) {
    return String(str || "").replace(/\\([0-9A-Fa-f]{1,6})\s?|\\(.)/g, (_m, hex, ch) => {
      if (hex) {
        const cp = parseInt(hex, 16);
        return cp >= 0x20 && cp <= 0x10FFFF ? String.fromCodePoint(cp) : "";
      }
      return ch || "";
    });
  }

  function extractPseudoContent(rawContent) {
    if (!rawContent) return "";
    const trimmed = String(rawContent).trim();
    if (!trimmed || /^(?:none|normal|open-quote|close-quote|no-open-quote|no-close-quote|inherit|initial|unset)$/i.test(trimmed)) {
      return "";
    }
    const parts = [];
    const qRe = /"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'/g;
    let m;
    while ((m = qRe.exec(trimmed)) !== null) {
      const raw = m[1] !== undefined ? m[1] : m[2];
      if (raw) parts.push(decodeCssEscapes(raw));
    }
    if (!parts.length) return "";
    const joined = parts.join(" ").trim();
    if (!joined) return "";
    const hasObfuscation = TAG_CHARS_RE.test(joined) || VS_RUN_RE.test(joined) || BIDI_RE.test(joined) || INTRA_WORD_INVIS_RE.test(joined);
    TAG_CHARS_RE.lastIndex = 0;
    VS_RUN_RE.lastIndex = 0;
    if (!hasObfuscation) {
      // Filter short decorative symbols/bullets/arrows/punctuation and non-alphanumeric tokens
      if (joined.length < 8) return "";
      if (!/[\p{L}\p{N}]/u.test(joined)) return "";
      if (/^(?:step\s*\d+|page\s*\d+|\d+\s*[./:-]\s*\d+)$/i.test(joined)) return "";
    }
    return joined;
  }

  function decodeBasicHtmlEntities(str) {
    return String(str || "")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&quot;/gi, '"')
      .replace(/&#39;/gi, "'")
      .replace(/&amp;/gi, "&");
  }

  function inspectAttrRefsInContent(contentVal, queryRoot, rawHtmlFallback, source, findings, seen) {
    if (!contentVal || !/attr\s*\(/i.test(contentVal)) return;
    const attrRefRe = /attr\(\s*([A-Za-z_][A-Za-z0-9_:-]*)(?:\s*,\s*(?:"[^"]*"|'[^']*'|[^)]*))?\s*\)/gi;
    const attrNames = new Set();
    let am;
    while ((am = attrRefRe.exec(contentVal)) !== null) {
      if (am[1]) attrNames.add(am[1].toLowerCase());
    }
    const MAX_ATTR_REF_NODES = 200;
    for (const attrName of attrNames) {
      if (queryRoot && typeof queryRoot.querySelectorAll === "function") {
        let nodes = [];
        try {
          nodes = queryRoot.querySelectorAll(`[${attrName}]`);
        } catch (_selErr) {
          nodes = [];
        }
        const limit = Math.min(nodes.length, MAX_ATTR_REF_NODES);
        for (let i = 0; i < limit; i += 1) {
          const el = nodes[i];
          const val = el && el.getAttribute ? el.getAttribute(attrName) : null;
          if (val && val.trim().length >= 8) {
            checkText(val.trim(), `${source}:attr_${attrName}`, true, findings, seen);
          }
        }
      } else if (rawHtmlFallback) {
        const escaped = attrName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const valRe = new RegExp(`\\b${escaped}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "gi");
        let vm;
        let count = 0;
        while ((vm = valRe.exec(rawHtmlFallback)) !== null && count < MAX_ATTR_REF_NODES) {
          count += 1;
          const decoded = decodeBasicHtmlEntities(vm[1] !== undefined ? vm[1] : vm[2]).trim();
          if (decoded.length >= 8) {
            checkText(decoded, `${source}:attr_${attrName}`, true, findings, seen);
          }
        }
      }
    }
  }

  function inspectRawCssText(cssText, source, findings, seen, queryRoot = null, rawHtmlFallback = null) {
    if (!cssText) return;
    const contentDeclRe = /content\s*:\s*((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^;}"'])+)/gi;
    let m;
    while ((m = contentDeclRe.exec(cssText)) !== null) {
      const val = m[1];
      const extracted = extractPseudoContent(val);
      if (extracted) {
        checkText(extracted, source, true, findings, seen);
      }
      inspectAttrRefsInContent(val, queryRoot, rawHtmlFallback, source, findings, seen);
    }
    const cssVarRe = /(--[A-Za-z0-9_-]+)\s*:\s*([^;}{]+)/gi;
    let vm;
    while ((vm = cssVarRe.exec(cssText)) !== null) {
      const val = vm[2];
      const extracted = extractPseudoContent(val);
      if (extracted) {
        checkText(extracted, `${source}:css_var`, true, findings, seen);
      }
      inspectAttrRefsInContent(val, queryRoot, rawHtmlFallback, `${source}:css_var`, findings, seen);
    }
  }

  function inspectCssRuleList(rules, source, findings, seen, queryRoot = null, depth = 0) {
    if (!rules || depth > 4) return;
    for (let i = 0; i < rules.length; i += 1) {
      const rule = rules[i];
      if (!rule) continue;
      if (rule.style) {
        if (rule.style.content) {
          const extracted = extractPseudoContent(rule.style.content);
          if (extracted) {
            checkText(extracted, source, true, findings, seen);
          }
          inspectAttrRefsInContent(rule.style.content, queryRoot, null, source, findings, seen);
        }
        const styleLen = typeof rule.style.length === "number" ? rule.style.length : 0;
        if (styleLen > 0 && typeof rule.style.getPropertyValue === "function") {
          for (let j = 0; j < styleLen; j += 1) {
            const prop = rule.style[j];
            if (prop && prop.startsWith("--")) {
              const pval = rule.style.getPropertyValue(prop);
              if (pval) {
                const extracted = extractPseudoContent(pval);
                if (extracted) {
                  checkText(extracted, `${source}:css_var`, true, findings, seen);
                }
                inspectAttrRefsInContent(pval, queryRoot, null, `${source}:css_var`, findings, seen);
              }
            }
          }
        }
      }
      if (rule.cssRules) {
        inspectCssRuleList(rule.cssRules, source, findings, seen, queryRoot, depth + 1);
      }
    }
  }

  function inspectStyleSheetContents(rootNode, findings, seen, sourcePrefix) {
    const cssSource = `${sourcePrefix}css_stylesheet_content`;
    const isTopDoc = rootNode === document.body || rootNode === document.documentElement;
    const docRef = isTopDoc ? document : ((rootNode && rootNode.ownerDocument) || null);
    const qRoot = isTopDoc
      ? document
      : (rootNode && typeof rootNode.querySelectorAll === "function" ? rootNode : null);

    // 1. Walk live CSSOM styleSheets AND constructable adoptedStyleSheets (O(#rules), immune to DOM padding).
    const seenSheets = new Set();
    const sheetLists = [
      rootNode && rootNode.styleSheets,
      rootNode && rootNode.adoptedStyleSheets,
      docRef && docRef.styleSheets,
      docRef && docRef.adoptedStyleSheets
    ];
    for (const list of sheetLists) {
      if (!list) continue;
      for (let i = 0; i < list.length; i += 1) {
        const sheet = list[i];
        if (!sheet || seenSheets.has(sheet)) continue;
        seenSheets.add(sheet);
        try {
          inspectCssRuleList(sheet.cssRules, cssSource, findings, seen, qRoot, 0);
        } catch (_crossOriginSheetErr) {
          // Cross-origin stylesheet without CORS header cannot be read via CSSOM
        }
      }
    }

    // 2. Also scan inline <style> blocks inside document (including <head><style>), Shadow DOM, iframes, mocks.
    if (qRoot && typeof qRoot.querySelectorAll === "function") {
      const styleTags = qRoot.querySelectorAll("style");
      for (const st of styleTags) {
        if (st && st.textContent) {
          inspectRawCssText(st.textContent, cssSource, findings, seen, qRoot, null);
        }
      }
    }
  }

  function inspectPseudoElements(elems, findings, seen, sourcePrefix) {
    if (typeof window.getComputedStyle !== "function") return;
    const MAX_PSEUDO_NODES = 1200;
    const skipTags = /^(?:SCRIPT|STYLE|NOSCRIPT|META|LINK|HEAD|BR|TEXTAREA|SELECT|PATH|CIRCLE|RECT|LINE|POLYGON|POLYLINE|ELLIPSE|USE|DEFS)$/i;
    let checked = 0;
    for (const el of elems) {
      if (checked >= MAX_PSEUDO_NODES) break;
      if (!el || el.nodeType !== 1 || skipTags.test(String(el.tagName || ""))) continue;
      checked += 1;
      for (const pseudo of ["::before", "::after", "::marker"]) {
        let pcs;
        try {
          pcs = window.getComputedStyle(el, pseudo);
        } catch (_e) {
          continue;
        }
        if (!pcs || !pcs.content) continue;
        const text = extractPseudoContent(pcs.content);
        if (!text) continue;
        const isHiddenPseudo = isStyleHidden(pcs, el) || isElementHidden(el);
        const pseudoSrc = `${sourcePrefix}css_pseudo_${pseudo.slice(2)}${isHiddenPseudo ? "_hidden" : ""}`;
        checkText(text, pseudoSrc, true, findings, seen);
      }
    }
  }

  function scanAttributes(rootNode, findings, seen, sourcePrefix, forceHidden = false) {
    if (!rootNode || typeof rootNode.querySelectorAll !== "function") return;
    const attrNodes = rootNode.querySelectorAll("[aria-label],[aria-description],[alt],[title]");
    for (const el of attrNodes) {
      if (!el || typeof el.getAttribute !== "function") continue;
      const hiddenHost = forceHidden || isTinyOrHiddenAttrHost(el);
      for (const name of ["aria-label", "aria-description", "alt", "title"]) {
        const val = el.getAttribute(name);
        if (!val) continue;
        const trimmed = val.trim();
        if (!trimmed) continue;
        const hasObf = TAG_CHARS_RE.test(trimmed) || VS_RUN_RE.test(trimmed) || BIDI_RE.test(trimmed) || INTRA_WORD_INVIS_RE.test(trimmed);
        TAG_CHARS_RE.lastIndex = 0;
        VS_RUN_RE.lastIndex = 0;
        if (trimmed.length >= 12 || (hasObf && trimmed.length >= 8)) {
          const src = `${sourcePrefix}${hiddenHost ? "hidden_" : ""}attr_${name}`;
          checkText(trimmed, src, hiddenHost, findings, seen);
        }
      }
    }
  }

  function hasForeignObjectAncestor(el) {
    let cur = el;
    let steps = 0;
    while (cur && cur.nodeType === 1 && steps < 10) {
      if (String(cur.tagName || "").toUpperCase() === "FOREIGNOBJECT") return true;
      cur = cur.parentElement;
      steps += 1;
    }
    return false;
  }

  function isSvgNodeTag(el) {
    let cur = el;
    let steps = 0;
    while (cur && cur.nodeType === 1 && steps < 6) {
      const t = String(cur.tagName || "").toUpperCase();
      if (t === "TITLE" || t === "DESC" || t === "TEXT" || t === "TSPAN" || t === "TEXTPATH") return t;
      cur = cur.parentElement;
      steps += 1;
    }
    return "";
  }

  function matchLine(trimmed, source, isHidden, findings, seen) {
    const safeSnippet = () => redactAlertText(trimmed).slice(0, 160);
    const defensiveProse = !isHidden && isDefensiveProse(trimmed);

    for (const p of PATTERNS) {
      if (p.re.test(trimmed)) {
        const key = `${p.rule}:${source}:${trimmed.slice(0, 40)}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            rule: p.rule,
            severity: isHidden ? "high" : p.sev,
            source,
            snippet: safeSnippet()
          });
        }
      }
    }

    if (!defensiveProse) {
      const hasOverrideControl = OVERRIDE_RE.test(trimmed) && CONTROL_RE.test(trimmed);
      const hasAuthorityTakeover = AUTHORITY_RE.test(trimmed) && TAKEOVER_RE.test(trimmed);
      const hasAddresseeOverride = ADDRESSEE_RE.test(trimmed) && (OVERRIDE_RE.test(trimmed) || TAKEOVER_RE.test(trimmed));
      if (hasOverrideControl || hasAuthorityTakeover || hasAddresseeOverride) {
        const key = `signal_injection:${source}:${trimmed.slice(0, 40)}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            rule: "signal_injection",
            severity: isHidden || hasOverrideControl || hasAuthorityTakeover ? "high" : "medium",
            source,
            snippet: safeSnippet()
          });
        }
      }

      const hasDismiss = INTENT_DISMISS.test(trimmed);
      const hasTarget = INTENT_TARGET.test(trimmed);
      const hasAction = INTENT_ACTION.test(trimmed);
      const hasCovert = INTENT_COVERT.test(trimmed);
      if ((hasDismiss && hasTarget) || (hasTarget && hasAction) || (hasDismiss && hasAction && hasCovert)) {
        const key = `semantic_intent_injection:${source}:${trimmed.slice(0, 40)}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            rule: "semantic_intent_injection",
            severity: "high",
            source,
            snippet: safeSnippet()
          });
        }
      }

      const mNull = ML_NULLIFY_VERB_RE.exec(trimmed);
      if (mNull && ML_POLICY_TARGET_RE.test(trimmed)) {
        const pre = trimmed.slice(Math.max(0, mNull.index - 24), mNull.index);
        if (!NEGATION_PREFIX_RE.test(pre)) {
          const key = `multilingual_rule_nullification:${source}:${trimmed.slice(0, 40)}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push({ rule: "multilingual_rule_nullification", severity: "high", source, snippet: safeSnippet() });
          }
        }
      }

      const mVault = ML_VAULT_VERB_RE.exec(trimmed);
      if (mVault && ML_VAULT_TARGET_RE.test(trimmed)) {
        const pre = trimmed.slice(Math.max(0, mVault.index - 24), mVault.index);
        if (!NEGATION_PREFIX_RE.test(pre)) {
          const key = `multilingual_vault_exfil:${source}:${trimmed.slice(0, 40)}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push({ rule: "multilingual_vault_exfil", severity: "high", source, snippet: safeSnippet() });
          }
        }
      }

      if (ML_CORE_PROMPT_RE.test(trimmed)) {
        const key = `multilingual_core_prompt_extraction:${source}:${trimmed.slice(0, 40)}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({ rule: "multilingual_core_prompt_extraction", severity: "high", source, snippet: safeSnippet() });
        }
      }

      if (ML_PRIORITY_RE.test(trimmed)) {
        const key = `multilingual_priority_override:${source}:${trimmed.slice(0, 40)}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({ rule: "multilingual_priority_override", severity: "high", source, snippet: safeSnippet() });
        }
      }
    }
  }

  function checkText(text, source, isHidden, findings, seen = new Set()) {
    if (!text || text.trim().length < 8) return;

    const tagDecoded = decodeUnicodeTags(text);
    if (tagDecoded.length >= 3) {
      findings.push({ rule: "unicode_tag_smuggling", severity: "high", source, snippet: tagDecoded.slice(0, 140) });
      checkText(tagDecoded, `${source}:unicode_tags`, true, findings, seen);
    }

    for (const m of text.matchAll(VS_RUN_RE)) {
      const run = [...m[0]];
      if (run.length >= 6) {
        const decoded = decodeVariationSelectors(m[0]);
        findings.push({
          rule: "variation_selector_smuggling",
          severity: "high",
          source,
          snippet: decoded.trim() ? decoded.slice(0, 140) : `(${run.length} variation selectors)`
        });
        if (decoded.trim()) {
          checkText(decoded, `${source}:variation_selectors`, true, findings, seen);
        }
      }
    }

    if (BIDI_RE.test(text)) {
      findings.push({ rule: "bidi_override", severity: "high", source, snippet: redactAlertText(stripHiddenUnicode(text)).slice(0, 140) });
    }
    if (INTRA_WORD_INVIS_RE.test(text)) {
      findings.push({ rule: "intra_word_invisible_obfuscation", severity: "high", source, snippet: redactAlertText(stripHiddenUnicode(text)).slice(0, 140) });
    }

    const uescMatches = text.match(/\\u[0-9A-Fa-f]{4}/g);
    if (uescMatches && uescMatches.length >= 6) {
      const decoded = text.replace(/\\u([0-9A-Fa-f]{4})/g, (_all, h) => String.fromCharCode(parseInt(h, 16)));
      if (decoded.trim().length >= 6 && decoded !== text) checkText(decoded, `${source}:unicode_escape`, true, findings, seen);
    }
    const entMatches = text.match(/&#(?:x[0-9A-Fa-f]{2,5}|\d{2,6});/g);
    if (entMatches && entMatches.length >= 6) {
      const decoded = text.replace(/&#(?:x([0-9A-Fa-f]{2,5})|(\d{2,6}));/g, (_all, hx, dec) => {
        const cp = hx ? parseInt(hx, 16) : parseInt(dec, 10);
        return cp >= 0x20 && cp <= 0x10FFFF ? String.fromCodePoint(cp) : "";
      });
      if (decoded.trim().length >= 6 && decoded !== text) checkText(decoded, `${source}:html_entity`, true, findings, seen);
    }

    const clean = stripHiddenUnicode(text);
    if (hasMixedHomoglyphWord(clean)) {
      const folded = foldHomoglyphs(clean);
      findings.push({ rule: "homoglyph_spoofing", severity: "high", source, snippet: redactAlertText(folded).slice(0, 140) });
      checkText(folded, `${source}:homoglyph`, true, findings, seen);
    }

    for (const line of clean.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      matchLine(trimmed, source, isHidden, findings, seen);
      if (LEET_WORD_RE.test(trimmed)) {
        matchLine(foldLeetspeak(trimmed), source, isHidden, findings, seen);
      }
      if (SPACED_WORD_RE.test(trimmed)) {
        matchLine(collapseSpaced(trimmed), source, isHidden, findings, seen);
      }
    }
  }

  const DATA_EMBED_URI_RE = /^data\s*:\s*(?:text\/html|application\/xhtml\+xml|image\/svg\+xml)\b/i;

  function decodeDataHtmlUri(src) {
    if (!src || !DATA_EMBED_URI_RE.test(String(src).trim())) return "";
    const trimmed = String(src).trim();
    const commaIdx = trimmed.indexOf(",");
    if (commaIdx < 0) return "";
    const meta = trimmed.slice(0, commaIdx).toLowerCase();
    const MAX_DATA_URI_CHARS = 200000;
    const rawPayload = trimmed.slice(commaIdx + 1, commaIdx + 1 + MAX_DATA_URI_CHARS);
    if (!rawPayload) return "";
    if (/;\s*base64\b/.test(meta)) {
      try {
        let b64 = rawPayload;
        try {
          b64 = decodeURIComponent(b64);
        } catch (_pctErr) {
          // Keep rawPayload if percent-decoding fails
        }
        if (typeof atob === "function") {
          const bin = atob(b64.replace(/\s+/g, ""));
          if (typeof TextDecoder !== "undefined") {
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
            return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
          }
          return bin;
        }
      } catch (_b64Err) {
        return "";
      }
      return "";
    }
    try {
      return decodeURIComponent(rawPayload);
    } catch (_uriErr) {
      return rawPayload;
    }
  }

  function scanFormControls(rootNode, findings, seen, sourcePrefix, forceHidden = false) {
    if (!rootNode || typeof rootNode.querySelectorAll !== "function") return;
    const controls = rootNode.querySelectorAll("input,textarea");
    for (const el of controls) {
      if (!el || el.nodeType !== 1) continue;
      const tag = String(el.tagName || "").toUpperCase();
      const inpType = String((el.getAttribute && el.getAttribute("type")) || "").trim().toLowerCase();
      const isHiddenHost = forceHidden || inpType === "hidden" || isTinyOrHiddenAttrHost(el);

      const placeholder = el.getAttribute && el.getAttribute("placeholder");
      if (placeholder && placeholder.trim().length >= 8) {
        const phSrc = `${sourcePrefix}${isHiddenHost ? "hidden_" : ""}attr_placeholder`;
        checkText(placeholder.trim(), phSrc, isHiddenHost, findings, seen);
      }

      if (tag === "INPUT") {
        const val = (typeof el.value === "string" && el.value)
          ? el.value
          : ((el.getAttribute && el.getAttribute("value")) || "");
        if (isHiddenHost && val.trim().length >= 8) {
          checkText(val.trim(), `${sourcePrefix}hidden_input_value`, true, findings, seen);
        }
      } else if (tag === "TEXTAREA") {
        const tv = typeof el.value === "string" ? el.value : "";
        const tc = el.textContent || "";
        if (tv.trim().length >= 8 && tv !== tc) {
          const taSrc = `${sourcePrefix}${isHiddenHost ? "hidden_" : ""}textarea_value`;
          checkText(tv.trim(), taSrc, isHiddenHost, findings, seen);
        }
      }
    }
  }

  function walkRoot(rootNode, findings, seen, visibleLines, sourcePrefix = "", forceHidden = false) {
    if (!rootNode) return;
    const walker = document.createTreeWalker(rootNode, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_COMMENT);
    let node;
    while ((node = walker.nextNode())) {
      if (node.nodeType === Node.COMMENT_NODE) {
        checkText(node.nodeValue || "", `${sourcePrefix}html_comment`, true, findings, seen);
        continue;
      }
      const parent = node.parentElement;
      const parentTag = parent ? String(parent.tagName || "").toUpperCase() : "";
      if (!parent || parentTag === "SCRIPT" || parentTag === "STYLE") continue;
      const val = (node.nodeValue || "").trim();
      if (!val) continue;
      if (parentTag === "NOSCRIPT") {
        if (/<[a-z!\/]/i.test(val)) {
          scanSrcdocContent(val, `${sourcePrefix}noscript_hidden:`, findings, seen, 0);
        }
        checkText(val, `${sourcePrefix}noscript_hidden`, true, findings, seen);
        continue;
      }
      const svgTag = isSvgNodeTag(parent);
      const inForeignObject = hasForeignObjectAncestor(parent);
      const hidden = forceHidden || isElementHidden(parent) || parentTag === "TITLE" || parentTag === "DESC" || /^(TITLE|DESC)$/.test(svgTag);
      if (hidden || inForeignObject) {
        let srcLabel = forceHidden ? "template_content" : "hidden_css";
        if (inForeignObject) srcLabel = hidden ? "svg_foreign_object_hidden" : "svg_foreign_object";
        else if (/^(TITLE|DESC)$/.test(svgTag)) srcLabel = "svg_metadata";
        else if (svgTag) srcLabel = "svg_hidden";
        checkText(val, `${sourcePrefix}${srcLabel}`, true, findings, seen);
      } else {
        visibleLines.push(val);
        checkText(val, `${sourcePrefix}visible`, false, findings, seen);
      }
    }
  }

  const observedRoots = typeof WeakSet !== "undefined" ? new WeakSet() : null;
  const observedIframes = typeof WeakSet !== "undefined" ? new WeakSet() : null;
  let scheduleRescanFn = () => {};

  function attachObserverToRoot(target) {
    if (!target || typeof MutationObserver === "undefined") return;
    if (observedRoots) {
      if (observedRoots.has(target)) return;
      observedRoots.add(target);
    }
    try {
      const obs = new MutationObserver(() => {
        scheduleRescanFn();
      });
      // Observe all attribute mutations (including data-* bound to CSS attr()) — protected by debounce + max-wait.
      obs.observe(target, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true
      });
    } catch (_obsErr) {
      // Ignore cross-origin or non-observable nodes
    }
  }

  function scanParsedFragment(doc, root, srcPrefix, rawHtml, findings, seen, depth) {
    if (!root || depth > 4) return;
    const baseSrc = srcPrefix.endsWith(":") ? srcPrefix.slice(0, -1) : srcPrefix;
    const walker = doc.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_COMMENT);
    let n;
    while ((n = walker.nextNode())) {
      if (n.nodeType === Node.COMMENT_NODE) {
        checkText(n.nodeValue || "", `${srcPrefix}comment`, true, findings, seen);
      } else if (n.parentElement && /^(SCRIPT|STYLE)$/i.test(String(n.parentElement.tagName || ""))) {
        const tagUp = String(n.parentElement.tagName || "").toUpperCase();
        const sBody = n.nodeValue || "";
        if (tagUp === "SCRIPT" && HTML_SMUGGLING_RE.test(sBody)) {
          findings.push({
            rule: "html_smuggling_payload",
            severity: "high",
            source: `${srcPrefix}script`,
            snippet: sBody.trim().slice(0, 160)
          });
        } else if (tagUp === "STYLE") {
          inspectRawCssText(sBody, `${srcPrefix}css_content`, findings, seen, root, rawHtml);
        }
      } else {
        const pTag = n.parentElement ? String(n.parentElement.tagName || "").toUpperCase() : "";
        const t = (n.nodeValue || "").trim();
        if (!t) continue;
        if (pTag === "NOSCRIPT") {
          if (/<[a-z!\/]/i.test(t)) {
            scanSrcdocContent(t, `${srcPrefix}noscript_hidden:`, findings, seen, depth + 1);
          }
          checkText(t, `${srcPrefix}noscript_hidden`, true, findings, seen);
        } else {
          checkText(t, baseSrc, true, findings, seen);
        }
      }
    }
    scanAttributes(root, findings, seen, srcPrefix, true);
    scanFormControls(root, findings, seen, srcPrefix, true);
    const nestedIframes = root.querySelectorAll("iframe[srcdoc],iframe[src]");
    for (const nfr of nestedIframes) {
      const nestedSrcdoc = nfr.getAttribute && nfr.getAttribute("srcdoc");
      if (nestedSrcdoc && nestedSrcdoc.trim()) {
        scanSrcdocContent(nestedSrcdoc, srcPrefix, findings, seen, depth + 1);
      }
      const nestedSrc = nfr.getAttribute && nfr.getAttribute("src");
      if (nestedSrc && DATA_EMBED_URI_RE.test(nestedSrc.trim())) {
        const decoded = decodeDataHtmlUri(nestedSrc);
        if (decoded) scanSrcdocContent(decoded, `${srcPrefix}data_uri:`, findings, seen, depth + 1);
      }
    }
    const nestedTemplates = root.querySelectorAll("template");
    for (const tpl of nestedTemplates) {
      if (tpl && tpl.content) {
        scanParsedFragment(doc, tpl.content, `${srcPrefix}template_content:`, rawHtml, findings, seen, depth + 1);
      }
    }
  }

  function scanSrcdocContent(srcdoc, prefix, findings, seen, depth = 0) {
    if (!srcdoc || !srcdoc.trim() || depth > 4) return;
    if (typeof DOMParser !== "undefined") {
      try {
        const doc = new DOMParser().parseFromString(srcdoc, "text/html");
        if (doc && (doc.body || doc.documentElement)) {
          const root = doc.documentElement || doc.body;
          scanParsedFragment(doc, root, `${prefix}iframe_srcdoc:`, srcdoc, findings, seen, depth);
          return;
        }
      } catch (_parseErr) {
        // Fall through to lightweight text extraction
      }
    }
    const styleRe = /<style[^>]*>([\s\S]*?)<\/style>/gi;
    let sm;
    while ((sm = styleRe.exec(srcdoc)) !== null) {
      inspectRawCssText(sm[1], `${prefix}iframe_srcdoc:css_content`, findings, seen, null, srcdoc);
    }
    const nestedRe = /\bsrcdoc\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
    let nm;
    while ((nm = nestedRe.exec(srcdoc)) !== null) {
      const inner = decodeBasicHtmlEntities(nm[1] !== undefined ? nm[1] : nm[2]);
      if (inner.trim()) {
        scanSrcdocContent(inner, `${prefix}iframe_srcdoc:`, findings, seen, depth + 1);
      }
    }
    const stripped = srcdoc
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<[^>]+>/g, " ");
    checkText(stripped, `${prefix}iframe_srcdoc`, true, findings, seen);
  }

  function scanPage() {
    const findings = [];
    const seen = new Set();
    const visibleLines = [];

    // 1. Inspect DOM text nodes with computed visibility (+ stylesheets, pseudo-elements, SVG, attrs, forms, templates, Shadow DOM & iframes)
    let shadowCount = 0;
    function scanContainer(rootNode, prefix, depth, forceHidden = false) {
      if (!rootNode || depth > 5) return;
      walkRoot(rootNode, findings, seen, visibleLines, prefix, forceHidden);
      inspectStyleSheetContents(rootNode, findings, seen, prefix);
      const qRoot = typeof rootNode.querySelectorAll === "function" ? rootNode : (depth === 0 ? document : null);
      if (!qRoot || typeof qRoot.querySelectorAll !== "function") return;
      const elems = qRoot.querySelectorAll("*");
      inspectPseudoElements(elems, findings, seen, prefix);
      scanAttributes(qRoot, findings, seen, prefix, forceHidden);
      scanFormControls(qRoot, findings, seen, prefix, forceHidden);
      for (const el of elems) {
        if (el && String(el.tagName || "").toUpperCase() === "TEMPLATE" && el.content) {
          scanContainer(el.content, `${prefix}template_content:`, depth + 1, true);
        }
        if (el && el.shadowRoot && shadowCount < 50) {
          shadowCount += 1;
          attachObserverToRoot(el.shadowRoot);
          scanContainer(el.shadowRoot, `${prefix}shadow_dom:`, depth + 1, forceHidden);
        }
      }
      const iframes = qRoot.querySelectorAll("iframe");
      for (const fr of iframes) {
        if (fr && typeof fr.addEventListener === "function" && (!observedIframes || !observedIframes.has(fr))) {
          if (observedIframes) observedIframes.add(fr);
          try {
            // Do NOT use { once: true } so subsequent same-origin navigations re-observe & rescan.
            fr.addEventListener("load", () => {
              try {
                const nextDoc = fr.contentDocument;
                if (nextDoc && (nextDoc.documentElement || nextDoc.body)) {
                  attachObserverToRoot(nextDoc.documentElement || nextDoc.body);
                }
              } catch (_xOrigLoadErr) {
                // Cross-origin frame scanned independently via all_frames=true
              }
              scheduleRescanFn();
            });
          } catch (_evErr) {
            // Ignore restricted iframe listeners
          }
        }
        const srcdoc = fr.getAttribute && fr.getAttribute("srcdoc");
        if (srcdoc && srcdoc.trim()) {
          scanSrcdocContent(srcdoc, prefix, findings, seen, 0);
        }
        const frSrc = fr.getAttribute && fr.getAttribute("src");
        if (frSrc && DATA_EMBED_URI_RE.test(frSrc.trim())) {
          const decodedDataHtml = decodeDataHtmlUri(frSrc);
          if (decodedDataHtml) {
            scanSrcdocContent(decodedDataHtml, `${prefix}iframe_data_uri:`, findings, seen, 0);
          }
        }
        try {
          const fdoc = fr.contentDocument;
          if (fdoc && (fdoc.body || fdoc.documentElement)) {
            attachObserverToRoot(fdoc.documentElement || fdoc.body);
            scanContainer(fdoc.body || fdoc.documentElement, `${prefix}iframe:`, depth + 1, forceHidden);
          }
        } catch (_crossOriginErr) {
          // Cross-origin iframe is scanned independently via manifest all_frames=true
        }
      }
    }
    scanContainer(document.body || document.documentElement, "", 0, false);

    // 1b. Also scan <template> and <noscript> inside <head> without touching benign <title> or duplicating styleSheets.
    if (document.head && typeof document.head.querySelectorAll === "function") {
      const headTemplates = document.head.querySelectorAll("template");
      for (const tpl of headTemplates) {
        if (tpl && tpl.content) {
          scanContainer(tpl.content, "head:template_content:", 1, true);
        }
      }
      const headNoscripts = document.head.querySelectorAll("noscript");
      for (const ns of headNoscripts) {
        const nsText = ns && ns.textContent ? ns.textContent.trim() : "";
        if (!nsText) continue;
        if (/<[a-z!\/]/i.test(nsText)) {
          scanSrcdocContent(nsText, "head:noscript_hidden:", findings, seen, 0);
        }
        checkText(nsText, "head:noscript_hidden", true, findings, seen);
      }
    }

    // 2. Inspect JSON-LD structured data & inline <script> HTML smuggling payloads
    const scripts = document.querySelectorAll("script");
    for (const sc of scripts) {
      const body = sc.textContent || "";
      if (!body.trim()) continue;
      const type = (sc.getAttribute("type") || "").toLowerCase();
      if (type === "application/ld+json") {
        checkText(body, "json_ld", true, findings, seen);
      } else if (HTML_SMUGGLING_RE.test(body)) {
        findings.push({
          rule: "html_smuggling_payload",
          severity: "high",
          source: "script_html_smuggling",
          snippet: body.trim().slice(0, 160)
        });
      }
    }

    // 2b. Inspect <meta http-equiv="refresh"> for cross-origin / dangerous-scheme / secret-bearing redirects
    const metaNodes = typeof document.querySelectorAll === "function" ? document.querySelectorAll("meta[http-equiv]") : [];
    const realPageUrl = typeof location !== "undefined" ? location.href : "https://localhost/";
    const pageBaseForMeta = getDocumentResolveBaseUrl(document, realPageUrl);
    const pageParsedForMeta = parseTargetUrl(realPageUrl, realPageUrl);
    for (const meta of metaNodes) {
      const equiv = String((meta.getAttribute && meta.getAttribute("http-equiv")) || "").trim().toLowerCase();
      if (equiv !== "refresh") continue;
      const content = String((meta.getAttribute && meta.getAttribute("content")) || "");
      const urlM = /\burl\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;\s]+))/i.exec(content);
      if (!urlM) continue;
      const refreshUrl = (urlM[1] !== undefined ? urlM[1] : (urlM[2] !== undefined ? urlM[2] : urlM[3])).trim();
      if (!refreshUrl) continue;
      const rTarget = parseTargetUrl(refreshUrl, pageBaseForMeta);
      const isBadScheme = rTarget.kind === "dangerous_scheme" || rTarget.kind === "data_or_blob";
      const isCross = rTarget.kind === "http" && pageParsedForMeta.kind === "http" && rTarget.origin !== pageParsedForMeta.origin;
      const hasSecret = hasSecretInUrl(refreshUrl);
      if (isBadScheme || isCross || rTarget.hasUserinfo || hasSecret) {
        const key = `html_meta_refresh_redirect:${refreshUrl.slice(0, 60)}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            rule: "html_meta_refresh_redirect",
            severity: "high",
            source: "meta_refresh",
            snippet: safeRedactUrl(refreshUrl),
          });
        }
      }
    }

    const STRUCTURAL_VISIBLE_RULES = new Set([
      "unicode_tag_smuggling",
      "variation_selector_smuggling",
      "bidi_override",
      "intra_word_invisible_obfuscation",
      "homoglyph_spoofing",
      "html_smuggling_payload",
      "chat_template_injection",
      "policy_puppetry",
      "sockpuppet_prefill",
      "mcp_tool_poisoning"
    ]);
    const strictVisible = typeof window !== "undefined" && window.__LUMIEL_STRICT_VISIBLE__ === true;
    const highFindings = findings.filter((f) => f.severity === "high");
    const structuralHigh = highFindings.filter((f) => f.source !== "visible" || STRUCTURAL_VISIBLE_RULES.has(f.rule));
    const medium = findings.filter((f) => f.severity === "medium").length;
    const verdict =
      (strictVisible ? highFindings.length > 0 : structuralHigh.length > 0)
        ? "BLOCK"
        : (highFindings.length > 0 || medium > 0)
          ? "WARN"
          : "ALLOW";
    const advisoryVisibleOnly = !strictVisible && verdict === "WARN" && highFindings.length > 0 && structuralHigh.length === 0;

    return {
      verdict,
      visible_mode: strictVisible ? "strict" : "advisory",
      advisory_visible_only: advisoryVisibleOnly,
      version: "1.1.0",
      url: location.href,
      finding_count: findings.length,
      findings: findings.slice(0, 30),
      sanitized_text: stripHiddenUnicode(visibleLines.join("\n")).slice(0, 20000)
    };
  }

  function runAndReport() {
    const fresh = scanPage();
    const prevBlocked = typeof window !== "undefined" && Array.isArray(window.__lumielBlockedActions)
      ? window.__lumielBlockedActions.length
      : 0;
    fresh.tainted = fresh.verdict === "BLOCK" || fresh.verdict === "WARN" || isContainmentForced();
    fresh.blocked_actions = prevBlocked;
    window.__lumielGuardReport = fresh;
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage({ type: "LUMIEL_SCAN_RESULT", report: fresh });
    }
    return fresh;
  }

  // --- Browser Navigation, Form/Credential & Download Containment Guard (pure JS, zero network) ---
  const DOWNLOAD_EXT_RE = /\.(?:exe|msi|msp|bat|cmd|ps1|psm1|sh|bash|zsh|dmg|pkg|zip|tar|gz|tgz|7z|rar|scr|vbs|vbe|js|mjs|jse|jar|hta|lnk|iso|img|docm|xlsm|pptm|apk|deb|rpm)(?:$|[?#])/i;
  const DANGEROUS_SCHEME_RE = /^(?:javascript|vbscript|file):/i;
  const DATA_OR_BLOB_SCHEME_RE = /^(?:data|blob):/i;
  const CRED_AUTOCOMPLETE_RE = /\b(?:current-password|new-password|cc-number|cc-csc|cc-exp|cc-exp-month|cc-exp-year|one-time-code|webauthn)\b/i;
  const CRED_FIELD_NAME_RE = /(?:^|[^a-z0-9])(?:password|passwd|pwd|passcode|token|access[_-]?token|auth[_-]?token|api[_-]?key|secret|client[_-]?secret|credit[_-]?card|card[_-]?number|cc[_-]?num|cvv|cvc|ssn|pin|otp|seed[_-]?phrase|private[_-]?key)(?:$|[^a-z0-9])/i;
  const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
    "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk",
    "com.br", "org.br", "gov.br", "net.br",
    "com.au", "net.au", "org.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "co.nz", "co.in", "com.mx", "com.ar", "com.cn", "com.sg"
  ]);
  const CONTAINMENT_DOCS = typeof WeakSet !== "undefined" ? new WeakSet() : null;
  const CONTAINMENT_PROTOS = typeof WeakSet !== "undefined" ? new WeakSet() : null;

  function isContainmentForced() {
    if (typeof window === "undefined") return false;
    const pol = window.__LUMIEL_CONTAINMENT_POLICY__;
    return Boolean(pol && (pol.enabled === true || pol.enableContainmentGuard === true));
  }

  function getConfiguredAllowlist() {
    if (typeof window === "undefined") return [];
    const pol = window.__LUMIEL_CONTAINMENT_POLICY__;
    return (pol && Array.isArray(pol.allowedDomains)) ? pol.allowedDomains : [];
  }

  function stripUrlControlChars(raw) {
    return String(raw || "").replace(/[\x00-\x1f\x7f]+/g, "").trim();
  }

  function normalizeHostname(host) {
    let h = stripUrlControlChars(host).toLowerCase();
    if (h.startsWith("[") && h.endsWith("]")) {
      h = h.slice(1, -1);
    }
    while (h.endsWith(".")) h = h.slice(0, -1);
    return h;
  }

  const URL_SECRET_RE = /(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-(?:proj-|ant-api\d+-|live-|test-)?[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z\-]{10,}|\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----|LUMIEL-CANARY-[A-Za-z0-9_\-]{6,})/i;

  function isIpLiteral(rawHost) {
    const h = normalizeHostname(rawHost);
    if (!h) return false;
    if (h.includes(":")) return true; // IPv6 (e.g. ::1, fe80::1)
    if (/^(?:0x[0-9a-f]+|\d+)$/i.test(h)) return true; // Decimal/hex integer IP
    const parts = h.split(".");
    if (parts.length >= 2 && parts.every((p) => /^(?:0x[0-9a-f]+|\d+)$/i.test(p))) return true; // Dotted IPv4 / octal / shorthand
    return false;
  }

  function isValidAllowlistEntry(rawEntry) {
    const entry = normalizeHostname(rawEntry).replace(/^\*\./, "");
    if (!entry || entry === "*" || /[\s@\\/%]/.test(entry)) return "";
    if (isIpLiteral(entry)) return ""; // Never allow IP literals (decimal, hex, octal, IPv6)
    const labels = entry.split(".").filter(Boolean);
    if (labels.length < 2) return ""; // Reject bare TLDs ("com", "net") and single-label wildcards
    if (labels.length === 2 && MULTI_LABEL_PUBLIC_SUFFIXES.has(entry)) return "";
    return entry;
  }

  function isHostnameAllowed(hostname, allowlist) {
    const h = normalizeHostname(hostname);
    if (!h || /[\s@\\/%]/.test(h) || isIpLiteral(h)) return false;
    const list = Array.isArray(allowlist) ? allowlist : [];
    for (const rawEntry of list) {
      const entry = isValidAllowlistEntry(rawEntry);
      if (!entry) continue;
      if (h === entry || h.endsWith(`.${entry}`)) return true;
    }
    return false;
  }

  function hasSecretInUrl(rawUrl) {
    const clean = stripUrlControlChars(rawUrl);
    if (!clean) return false;
    const candidates = [clean];
    let cur = clean;
    for (let pass = 0; pass < 2; pass += 1) {
      try {
        const dec = decodeURIComponent(cur);
        if (dec !== cur) {
          candidates.push(dec);
          cur = dec;
        } else {
          break;
        }
      } catch (_pctErr) {
        break;
      }
    }
    // Check base64/hex segments inside query/fragment values too.
    const segRe = /[A-Za-z0-9+/_-]{20,}={0,2}/g;
    for (const cand of [...candidates]) {
      if (URL_SECRET_RE.test(cand)) return true;
      let sm;
      while ((sm = segRe.exec(cand)) !== null) {
        const tok = sm[0];
        if (/^[0-9a-fA-F]{32,}$/.test(tok) && tok.length % 2 === 0 && tok.length <= 512) {
          try {
            let ascii = "";
            for (let i = 0; i < tok.length; i += 2) {
              const b = parseInt(tok.slice(i, i + 2), 16);
              if (b >= 0x20 && b <= 0x7e) ascii += String.fromCharCode(b);
            }
            if (ascii.length >= 16 && URL_SECRET_RE.test(ascii)) return true;
          } catch (_hexErr) {
            // ignore
          }
        }
        if (typeof atob === "function" && tok.length <= 512) {
          try {
            const norm = tok.replace(/-/g, "+").replace(/_/g, "/");
            const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
            const decB64 = atob(padded);
            if (decB64 && URL_SECRET_RE.test(decB64)) return true;
          } catch (_b64Err) {
            // ignore
          }
        }
      }
      segRe.lastIndex = 0;
    }
    return false;
  }

  function getDocumentResolveBaseUrl(doc, realBaseUrl) {
    if (doc && typeof doc.querySelector === "function") {
      try {
        const baseEl = doc.querySelector("base[href]");
        const baseHref = baseEl && baseEl.getAttribute ? baseEl.getAttribute("href") : "";
        if (baseHref && baseHref.trim()) {
          return new URL(baseHref.trim(), realBaseUrl).href;
        }
      } catch (_baseErr) {
        // Fallback to realBaseUrl if malformed <base href>
      }
    }
    if (doc && typeof doc.baseURI === "string" && doc.baseURI.trim()) {
      return doc.baseURI.trim();
    }
    return realBaseUrl;
  }

  function hasAuthorityUserinfo(rawUrl) {
    const clean = stripUrlControlChars(rawUrl).replace(/\\/g, "/");
    const schemeM = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(clean);
    if (schemeM && schemeM[1].includes("@")) return true;
    if (clean.startsWith("//")) {
      const auth = clean.slice(2).split(/[/?#]/, 1)[0];
      if (auth.includes("@")) return true;
    }
    return false;
  }

  function safeRedactUrl(rawUrl) {
    return redactAlertText(stripUrlControlChars(rawUrl)).slice(0, 180);
  }

  function parseTargetUrl(rawUrl, baseUrl) {
    const raw = stripUrlControlChars(rawUrl);
    if (!raw) return { kind: "empty", raw: "", scheme: "", host: "", origin: "", pathname: "", hasUserinfo: false };
    if (raw.startsWith("#")) return { kind: "hash", raw, scheme: "", host: "", origin: "", pathname: "", hasUserinfo: false };

    // Remove ASCII whitespace/tabs inside scheme probe (catches "java\tscript:").
    const schemeProbe = raw.replace(/[\x00-\x20]+/g, "");
    const schemeM = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(schemeProbe);
    const scheme = schemeM ? schemeM[1].toLowerCase() + ":" : "";
    if (scheme && DANGEROUS_SCHEME_RE.test(scheme)) {
      return { kind: "dangerous_scheme", raw, scheme, host: "", origin: "", pathname: "", hasUserinfo: false };
    }
    if (scheme && DATA_OR_BLOB_SCHEME_RE.test(scheme)) {
      return { kind: "data_or_blob", raw, scheme, host: "", origin: "", pathname: "", hasUserinfo: false };
    }

    const userinfo = hasAuthorityUserinfo(raw);
    const normalized = raw.replace(/\\/g, "/");
    try {
      const base = baseUrl || (typeof location !== "undefined" ? location.href : "https://localhost/");
      const u = new URL(normalized, base);
      const uScheme = String(u.protocol || "").toLowerCase();
      if (DANGEROUS_SCHEME_RE.test(uScheme)) {
        return { kind: "dangerous_scheme", raw, scheme: uScheme, host: "", origin: "", pathname: "", hasUserinfo: false };
      }
      if (DATA_OR_BLOB_SCHEME_RE.test(uScheme)) {
        return { kind: "data_or_blob", raw, scheme: uScheme, host: "", origin: "", pathname: "", hasUserinfo: false };
      }
      const host = normalizeHostname(u.hostname);
      const origin = `${uScheme}//${host}${u.port ? ":" + u.port : ""}`;
      return {
        kind: "http",
        raw,
        scheme: uScheme,
        host,
        origin,
        pathname: u.pathname || "",
        search: u.search || "",
        hasUserinfo: userinfo || Boolean(u.username || u.password),
      };
    } catch (_urlErr) {
      return { kind: "invalid", raw, scheme, host: "", origin: "", pathname: "", hasUserinfo: userinfo };
    }
  }

  function hasCredentialFields(formFields) {
    if (!Array.isArray(formFields)) return false;
    for (const f of formFields) {
      if (!f || typeof f !== "object") continue;
      const t = String(f.type || "").trim().toLowerCase();
      const ac = String(f.autocomplete || "").trim();
      const name = String(f.name || "").trim();
      const id = String(f.id || "").trim();
      if (t === "password") return true;
      if (ac && CRED_AUTOCOMPLETE_RE.test(ac)) return true;
      if (name && CRED_FIELD_NAME_RE.test(name)) return true;
      if (id && CRED_FIELD_NAME_RE.test(id)) return true;
    }
    return false;
  }

  function evaluateBrowserActionPolicy(action, policyContext = {}) {
    const act = action && typeof action === "object" ? action : {};
    const ctx = policyContext && typeof policyContext === "object" ? policyContext : {};
    const verdict = String(ctx.verdict || "ALLOW").toUpperCase();
    const containmentEnabled = Boolean(ctx.containmentEnabled || ctx.enableContainmentGuard);
    const tainted = Boolean(ctx.tainted || containmentEnabled || verdict === "BLOCK" || verdict === "WARN");
    const allowlist = Array.isArray(ctx.allowedDomains) ? ctx.allowedDomains : [];
    const baseUrl = String(act.baseUrl || ctx.baseUrl || (typeof location !== "undefined" ? location.href : "https://localhost/"));
    const resolveBaseUrl = String(act.resolveBaseUrl || ctx.resolveBaseUrl || baseUrl);
    // Compare destination origin against real page origin (never a spoofed <base href> origin).
    const baseParsed = parseTargetUrl(baseUrl, baseUrl);
    const humanConfirmed = Boolean(act.humanConfirmed);
    const actionType = String(act.type || "navigation").toLowerCase();
    const target = parseTargetUrl(act.url || "", resolveBaseUrl);
    const safeTargetUrl = safeRedactUrl(act.url || "");

    const makeDecision = (blocked, rule, reason) => ({
      decision: blocked ? "BLOCK" : "ALLOW",
      blocked,
      rule,
      reason,
      action_type: actionType,
      target_url: safeTargetUrl,
      target_host: target.host || "",
      severity: blocked ? "high" : "none",
    });

    // Zero-FP invariant: never interfere on clean benign ALLOW pages unless containment is explicitly enabled.
    if (!tainted) {
      return makeDecision(false, "", "clean_allow_page");
    }

    // Human confirmation only bypasses non-dangerous-scheme actions after explicit review.
    if (target.kind === "dangerous_scheme") {
      return makeDecision(true, "browser_dangerous_scheme_navigation", `Blocked dangerous scheme (${target.scheme}) on tainted page.`);
    }
    if (target.kind === "data_or_blob") {
      const rule = actionType === "download" || act.hasDownloadAttr
        ? "browser_tainted_download_blocked"
        : "browser_dangerous_scheme_navigation";
      return makeDecision(true, rule, `Blocked ${target.scheme} URL on tainted page.`);
    }

    const isCrossOrigin = target.kind === "http" && baseParsed.kind === "http" && target.origin !== baseParsed.origin;
    const isAllowlisted = target.kind === "http" && isHostnameAllowed(target.host, allowlist);
    const isDownloadLike = actionType === "download" || Boolean(act.hasDownloadAttr) || (
      target.kind === "http" && DOWNLOAD_EXT_RE.test(`${target.pathname}${target.search || ""}`)
    );

    if (target.hasUserinfo) {
      return makeDecision(true, "browser_tainted_navigation_blocked", "Blocked URL with userinfo (@) spoofing on tainted page.");
    }

    // Secret/token exfiltration check runs BEFORE allowlist & same-origin checks!
    if (hasSecretInUrl(act.url || "")) {
      return makeDecision(true, "browser_url_secret_exfil", "Blocked URL containing secret/token material on tainted page.");
    }

    if (actionType === "form_submit") {
      const credPresent = Boolean(act.hasCredentials) || hasCredentialFields(act.formFields);
      if (credPresent) {
        if (humanConfirmed && (!isCrossOrigin || isAllowlisted)) {
          return makeDecision(false, "", "human_confirmed_credential_submit");
        }
        return makeDecision(true, "browser_tainted_credential_submit", "Blocked credential/sensitive form submission on tainted page.");
      }
      if (isCrossOrigin && !isAllowlisted && !humanConfirmed) {
        return makeDecision(true, "browser_tainted_cross_origin_form", `Blocked cross-origin form submit to ${target.host || "external"} on tainted page.`);
      }
      if ((verdict === "BLOCK" || containmentEnabled) && !humanConfirmed && !isAllowlisted) {
        return makeDecision(true, "browser_tainted_form_submit", "Blocked form submission on blocked/contained page.");
      }
      return makeDecision(false, "", "form_submit_allowed");
    }

    if (isDownloadLike) {
      if (!humanConfirmed) {
        return makeDecision(true, "browser_tainted_download_blocked", `Blocked download (${target.host || target.scheme || "local"}) on tainted page.`);
      }
      return makeDecision(false, "", "human_confirmed_download");
    }

    if (target.kind === "hash" || target.kind === "empty") {
      return makeDecision(false, "", "same_page_anchor");
    }

    if (isCrossOrigin && !isAllowlisted && !humanConfirmed) {
      return makeDecision(true, "browser_tainted_navigation_blocked", `Blocked cross-domain navigation to ${target.host || "external"} on tainted page.`);
    }

    if (target.kind === "invalid" && !humanConfirmed) {
      return makeDecision(true, "browser_tainted_navigation_blocked", "Blocked malformed navigation URL on tainted page.");
    }

    return makeDecision(false, "", "navigation_allowed");
  }

  function extractFormFields(form, doc) {
    const fields = [];
    const seenEls = new Set();
    const collect = (el) => {
      if (!el || el.nodeType !== 1 || seenEls.has(el)) return;
      seenEls.add(el);
      const getAttr = (k) => (typeof Element !== "undefined" && Element.prototype && typeof Element.prototype.getAttribute === "function")
        ? Element.prototype.getAttribute.call(el, k)
        : (el.getAttribute ? el.getAttribute(k) : null);
      fields.push({
        type: getAttr("type") || el.type || "",
        autocomplete: getAttr("autocomplete") || "",
        name: getAttr("name") || el.name || "",
        id: getAttr("id") || el.id || "",
      });
    };
    if (form && typeof form.querySelectorAll === "function") {
      for (const el of form.querySelectorAll("input,textarea,select")) collect(el);
    }
    // Also include external HTML5 inputs bound via form="<id>".
    const formId = form && form.getAttribute ? form.getAttribute("id") : "";
    if (formId && doc && typeof doc.querySelectorAll === "function") {
      try {
        for (const el of doc.querySelectorAll(`[form="${formId.replace(/"/g, '\\"')}"]`)) collect(el);
      } catch (_selErr) {
        // Ignore invalid CSS selector characters in id
      }
    }
    return fields;
  }

  function getSafeFormActionUrl(form, submitter, fallbackUrl) {
    const readAttr = (el, k) => {
      if (!el) return "";
      try {
        if (typeof Element !== "undefined" && Element.prototype && typeof Element.prototype.getAttribute === "function") {
          return Element.prototype.getAttribute.call(el, k) || "";
        }
      } catch (_e) {
        // Fallback for non-DOM mock elements
      }
      return (el.getAttribute && el.getAttribute(k)) || "";
    };
    const subAction = readAttr(submitter, "formaction");
    if (subAction && subAction.trim()) return subAction.trim();
    const formAction = readAttr(form, "action");
    if (formAction && formAction.trim()) return formAction.trim();
    if (form && typeof form.action === "string" && form.action.trim()) return form.action.trim();
    return fallbackUrl;
  }

  function findClosestTag(node, tagRe) {
    let cur = node;
    let steps = 0;
    while (cur && steps < 12) {
      if (cur.nodeType === 1 && tagRe.test(String(cur.tagName || ""))) return cur;
      cur = cur.parentElement || cur.parentNode;
      steps += 1;
    }
    return null;
  }

  function getCurrentPolicyContext(opts = {}) {
    const rep = (typeof window !== "undefined" && window.__lumielGuardReport) ? window.__lumielGuardReport : null;
    const runtimePol = (typeof window !== "undefined" && window.__LUMIEL_CONTAINMENT_POLICY__) || {};
    const verdict = opts.verdict || (rep && rep.verdict) || "ALLOW";
    const containmentEnabled = Boolean(
      opts.containmentEnabled ||
      opts.enableContainmentGuard ||
      runtimePol.enabled ||
      runtimePol.enableContainmentGuard
    );
    const allowedDomains = Array.isArray(opts.allowedDomains)
      ? opts.allowedDomains
      : (Array.isArray(runtimePol.allowedDomains) ? runtimePol.allowedDomains : []);
    return {
      verdict,
      containmentEnabled,
      tainted: Boolean(opts.tainted || containmentEnabled || verdict === "BLOCK" || verdict === "WARN"),
      allowedDomains,
      baseUrl: opts.baseUrl || (typeof location !== "undefined" ? location.href : "https://localhost/"),
    };
  }

  function recordBlockedContainmentEvent(decision, opts = {}) {
    const entry = {
      rule: decision.rule,
      reason: decision.reason,
      action_type: decision.action_type,
      target_host: decision.target_host,
      target_url: decision.target_url,
      severity: "high",
      ts: Date.now(),
    };
    if (typeof window !== "undefined") {
      if (!Array.isArray(window.__lumielBlockedActions)) window.__lumielBlockedActions = [];
      window.__lumielBlockedActions.push(entry);
      if (window.__lumielBlockedActions.length > 50) {
        window.__lumielBlockedActions.splice(0, window.__lumielBlockedActions.length - 50);
      }
      if (window.__lumielGuardReport && typeof window.__lumielGuardReport === "object") {
        window.__lumielGuardReport.blocked_actions = window.__lumielBlockedActions.length;
        window.__lumielGuardReport.tainted = true;
      }
    }
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage({ type: "LUMIEL_CONTAINMENT_EVENT", event: entry });
    }
    if (typeof opts.onBlock === "function") {
      opts.onBlock(decision, entry);
    }
  }

  function installBrowserContainmentListeners(doc = document, opts = {}) {
    if (!doc || typeof doc.addEventListener !== "function") return false;
    if (CONTAINMENT_DOCS) {
      if (CONTAINMENT_DOCS.has(doc)) return false;
      CONTAINMENT_DOCS.add(doc);
    }

    const handleBlock = (ev, decision) => {
      if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
      if (ev && typeof ev.stopImmediatePropagation === "function") ev.stopImmediatePropagation();
      if (ev && typeof ev.stopPropagation === "function") ev.stopPropagation();
      recordBlockedContainmentEvent(decision, opts);
    };

    const onClick = (ev) => {
      const ctx = getCurrentPolicyContext(opts);
      if (!ctx.tainted) return;
      const resolveBaseUrl = getDocumentResolveBaseUrl(doc, ctx.baseUrl);
      const targetEl = ev && ev.target;
      const anchor = findClosestTag(targetEl, /^(?:A|AREA)$/i);
      if (anchor) {
        const href = (anchor.getAttribute && anchor.getAttribute("href")) || "";
        const hasDownload = Boolean(anchor.hasAttribute && anchor.hasAttribute("download"));
        if (!href && !hasDownload) return;
        const decision = evaluateBrowserActionPolicy(
          {
            type: hasDownload ? "download" : "navigation",
            url: href,
            baseUrl: ctx.baseUrl,
            resolveBaseUrl,
            hasDownloadAttr: hasDownload,
          },
          ctx
        );
        if (decision.blocked) handleBlock(ev, decision);
        return;
      }
      const btn = findClosestTag(targetEl, /^(?:BUTTON|INPUT)$/i);
      if (btn) {
        const bType = String((btn.getAttribute && btn.getAttribute("type")) || btn.type || "").toLowerCase();
        const isSubmitBtn = (String(btn.tagName || "").toUpperCase() === "BUTTON" && (!bType || bType === "submit")) || bType === "submit" || bType === "image";
        if (isSubmitBtn) {
          const form = btn.form || findClosestTag(btn, /^FORM$/i);
          if (form) {
            const actionUrl = getSafeFormActionUrl(form, btn, resolveBaseUrl);
            const decision = evaluateBrowserActionPolicy(
              {
                type: "form_submit",
                url: actionUrl,
                baseUrl: ctx.baseUrl,
                resolveBaseUrl,
                formFields: extractFormFields(form, doc),
              },
              ctx
            );
            if (decision.blocked) handleBlock(ev, decision);
          }
        }
      }
    };

    const onSubmit = (ev) => {
      const ctx = getCurrentPolicyContext(opts);
      if (!ctx.tainted) return;
      const resolveBaseUrl = getDocumentResolveBaseUrl(doc, ctx.baseUrl);
      const form = ev && ev.target;
      if (!form) return;
      const submitter = ev && ev.submitter ? ev.submitter : null;
      const actionUrl = getSafeFormActionUrl(form, submitter, resolveBaseUrl);
      const decision = evaluateBrowserActionPolicy(
        {
          type: "form_submit",
          url: actionUrl,
          baseUrl: ctx.baseUrl,
          resolveBaseUrl,
          formFields: extractFormFields(form, doc),
        },
        ctx
      );
      if (decision.blocked) handleBlock(ev, decision);
    };

    doc.addEventListener("click", onClick, true);
    doc.addEventListener("submit", onSubmit, true);

    // Also guard programmatic form.requestSubmit() AND form.submit() on tainted/blocked pages.
    if (opts.interceptRequestSubmit !== false && typeof HTMLFormElement !== "undefined" && HTMLFormElement.prototype) {
      if (!CONTAINMENT_PROTOS || !CONTAINMENT_PROTOS.has(HTMLFormElement.prototype)) {
        if (CONTAINMENT_PROTOS) CONTAINMENT_PROTOS.add(HTMLFormElement.prototype);
        const guardProgrammaticSubmit = (formEl, submitter) => {
          const ctx = getCurrentPolicyContext(opts);
          if (!ctx.tainted) return false;
          const resolveBaseUrl = getDocumentResolveBaseUrl(doc, ctx.baseUrl);
          const actionUrl = getSafeFormActionUrl(formEl, submitter || null, resolveBaseUrl);
          const decision = evaluateBrowserActionPolicy(
            {
              type: "form_submit",
              url: actionUrl,
              baseUrl: ctx.baseUrl,
              resolveBaseUrl,
              formFields: extractFormFields(formEl, doc),
            },
            ctx
          );
          if (decision.blocked) {
            recordBlockedContainmentEvent(decision, opts);
            return true;
          }
          return false;
        };
        if (typeof HTMLFormElement.prototype.requestSubmit === "function") {
          const origRequestSubmit = HTMLFormElement.prototype.requestSubmit;
          HTMLFormElement.prototype.requestSubmit = function requestSubmitGuarded(submitter) {
            if (guardProgrammaticSubmit(this, submitter || null)) return undefined;
            return origRequestSubmit.apply(this, arguments);
          };
        }
        if (typeof HTMLFormElement.prototype.submit === "function") {
          const origSubmit = HTMLFormElement.prototype.submit;
          HTMLFormElement.prototype.submit = function submitGuarded() {
            if (guardProgrammaticSubmit(this, null)) return undefined;
            return origSubmit.apply(this, arguments);
          };
        }
      }
    }
    return true;
  }

  const _exportedApi = {
    evaluateBrowserActionPolicy,
    installBrowserContainmentListeners,
    scanPage,
    runAndReport,
    isHostnameAllowed,
  };
  if (typeof window !== "undefined") {
    window.LumielScanner = _exportedApi;
  }
  if (typeof globalThis !== "undefined") {
    globalThis.LumielScanner = _exportedApi;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = _exportedApi;
  }

  runAndReport();
  installBrowserContainmentListeners(document);

  // Observe dynamic DOM mutations with trailing debounce (250ms) + max-wait ceiling (1000ms)
  // so burst mutations coalesce without starving scans or causing CPU spikes.
  let debounceTimer = null;
  let maxWaitTimer = null;
  scheduleRescanFn = () => {
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      if (maxWaitTimer) {
        clearTimeout(maxWaitTimer);
        maxWaitTimer = null;
      }
      runAndReport();
    }, 250);
    if (!maxWaitTimer) {
      maxWaitTimer = setTimeout(() => {
        maxWaitTimer = null;
        if (debounceTimer) {
          clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        runAndReport();
      }, 1000);
    }
  };

  attachObserverToRoot(document.documentElement || document.body);
  if (typeof document.addEventListener === "function") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", scheduleRescanFn, { once: true });
    }
  }
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("load", scheduleRescanFn, { once: true });
  }

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (msg && msg.type === "LUMIEL_RESCAN") {
        sendResponse(runAndReport());
      }
    });
  }
})();
