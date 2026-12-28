"""The build, test and database tools of the usual languages, for work that goes on after outside content.

Each tool has the words it may start with. An option that loads code, names another server or points outside
the project is refused for all of them. Whatever is not recognized here is simply not usual.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from typing import Callable

from . import quick_re as re

# First words of the call, without options.
_VERBS = {
    "swift": r"build|test|run|package (?:resolve|describe)", "composer": r"install|validate|test|dump-autoload|outdated|show", "cargo": r"tree|doc|metadata|nextest run",
    "dotnet": r"(?:build|test|run|format|restore|clean)\b.*|ef (?:migrations (?:add \w+|list)|database update)", "flutter": r"pub get|analyze|test\b.*|build (?:apk|ios|web|appbundle|windows|macos|linux)|clean|gen-l10n|doctor",
    "dart": r"analyze|format \S+|test\b.*|pub get|run build_runner build", "deno": r"(?:task \w+|check|fmt|lint|test)\b.*", "alembic": r"(?:upgrade|downgrade|current|history|revision|check)\b.*",
    "ninja": r"[\w ]*", "meson": r"(?:setup|compile|test)\b.*", "bazel": r"(?:build|test|query) //[\w/.:]*", "zig": r"build(?: \w+)?|test \S+|fmt \S+", "mix": r"test\b.*|compile|format|deps\.get|ecto\.(?:migrate|create)|credo",
    "stack": r"build|test", "cabal": r"build|test|update", "terraform": r"fmt|validate|plan|show|init|output", "tofu": r"fmt|validate|plan|show|init|output",
    "kubectl": r"(?:get|describe|logs|top|explain|rollout status|config current-context|api-resources)\b(?!.*\b(?:secrets?|configmaps?|cm)\b).*", "helm": r"(?:template|lint|list|status|history)\b.*",
    "ansible-lint": r".*", "shellcheck": r".+", "hadolint": r".+", "yamllint": r".+", "markdownlint": r".+", "actionlint": r".*", "pre-commit": r"run\b.*", "rubocop": r".*", "rspec": r".*", "rake": r"(?:test|spec|db:migrate|assets:precompile|lint)?",
    "rails": r"(?:test|routes|db:(?:migrate|seed|prepare|status))\b.*", "phpunit": r".*", "phpstan": r"analy[sz]e\b.*", "golangci-lint": r"run\b.*", "gofmt": r".+", "rustfmt": r".+", "clang-format": r".+", "swiftlint": r".*", "ktlint": r".*",
    "turbo": r"(?:run )?(?:build|lint|test|typecheck|dev|check)\b.*", "nx": r"(?:build|lint|test|serve|graph|affected|run) ?.*", "next": r"build|lint|dev|start", "vite": r"build|dev|preview|", "astro": r"build|check|dev|sync", "expo": r"lint|doctor|export|start|install --check|prebuild",
    "prisma": r"generate|format|validate|studio|migrate (?:dev|status|diff)\b.*|db (?:push|seed|pull)", "playwright": r"test\b.*|show-report", "cypress": r"run\b.*", "drizzle-kit": r"generate|check", "svelte-check": r".*", "biome": r"(?:check|lint|format)\b.*", "stylelint": r".+",
    "knip": r"", "madge": r".+", "tsup": r"", "rollup": r"", "webpack": r"", "esbuild": r"\S+", "coverage": r"(?:report|html|xml)|run (?:pytest|unittest)\b.*|run \S+\.py\b.*", "pylint": r".+", "bandit": r".*", "sphinx-build": r"\S+ \S+", "mkdocs": r"build|serve", "nox": r"", "pyright": r".*",
    "latexmk": r"\S+\.tex", "pdflatex": r"\S+\.tex", "xelatex": r"\S+\.tex", "rscript": r"\S+\.r\b.*", "jupyter": r"nbconvert \S+(?: \S+)*", "lsof": r":\d+|", "ps": r"aux|", "netstat": r"", "ss": r"", "free": r"", "uptime": r"", "uname": r"", "whoami": r"", "nproc": r"",
    "ffprobe": r"\S+\.\w{2,4}", "identify": r"\S+\.\w{2,4}", "pip": r"(?:list|freeze|check|show [\w.-]+)", "pip3": r"(?:list|freeze|check|show [\w.-]+)",
}
_GRADLE_RE = re.compile(r"(?::?[\w-]+:)*(?:assemble|build|test|check|clean|lint|compile|bundle|install|ktlint|detekt|spotless|connected|dependencies|tasks)\w*")
_MAVEN = {"test", "package", "compile", "verify", "clean", "validate"}
_GH_RE = re.compile(r"(?:pr (?:view|checks|diff)(?: \d+)?|pr (?:list|status)|issue (?:view \d+|list|status)|run (?:list|view(?: \d+)?|watch(?: \d+)?)|release list|repo view|auth status|workflow list)")
_WRAPPERS = {"uv": "run", "poetry": "run", "pdm": "run", "hatch": "run", "pipenv": "run", "rye": "run", "bundle": "exec"}
_WRAPPER_VERBS = {"uv": r"sync|lock|tree|pip (?:list|check)", "poetry": r"install|lock|check|show", "pdm": r"install|lock|list", "hatch": r"build|fmt|test", "pipenv": r"install|sync|check", "rye": r"sync|lock|build", "bundle": r"install|check|outdated"}
_NPX = {"expo", "prisma", "playwright", "cypress", "next", "vite", "astro", "turbo", "nx", "drizzle-kit", "svelte-check", "biome", "knip", "madge", "stylelint", "markdownlint", "tsup", "rollup", "webpack", "esbuild", "pyright"}
_BAD_FLAG_RE = re.compile(
    r"^-{1,2}(?:[\w-]*(?:config|wrap|bootstrap|adapter|post|require|import|plugin|loader|preload|eval|exec|script|hook|registry|index|source|repo|remote|proxy|url|shell|escape|prefix|root|userconfig|global|define|token|password|secret|filter|include|"
    r"init-file|init-script|backend|kubeconfig|server|context|as\b|manifest|allow|module|render|env)[\w-]*|(?-i:[AeEICPcrRK]|D\w*)|o(?:json|yaml|go)\w*)(?:=|$)", re.IGNORECASE)
_FLAG_OK = {("dotnet", "-c"), ("ps", "-e"), ("ps", "-ef"), ("ansible-lint", "-p"), ("playwright", "--project"), ("kubectl", "-c"), ("ctest", "--output-on-failure"), ("pytest", "-e"), ("coverage", "-m"), ("jupyter", "--execute"), ("grep", "-E")}
_FLAG_RE = re.compile(r"-{1,2}[A-Za-z][\w-]{0,40}(?:=[\w./*,:@%+-]{0,120})?|-j?\d+|--")
_STARTS_LOCAL_RE = re.compile(r"\.{1,2}(?:/|$)|[\w@*.-]+(?:/|$)")
_HELP_LEAKS = {("ps", "eww"), ("ps", "auxe"), ("ps", "axe")}
_MEDIA_RE = re.compile(r"[\w ./()-]+\.(?:mp4|mov|mkv|webm|avi|gif|mp3|wav|m4a|aac|flac|ogg|png|jpe?g|webp|tiff?|bmp|ico|avif)", re.IGNORECASE)
_DOC_RE = re.compile(r"[\w ./()-]+\.(?:md|markdown|rst|html?|docx|odt|epub|tex|pdf|txt|ipynb|pptx)", re.IGNORECASE)
_READS_ONLY = {"wc", "grep", "head", "tail", "ls", "stat", "file", "basename", "dirname", "sort"}
_BAD_PORTS = {"2375", "2376", "9222", "9229", "6443", "10250", "8500", "11434"}
_LOCAL_URL_RE = re.compile(r"(?:http://)?(?:localhost|127\.0\.0\.1)(?::(\d{2,5}))?(?:/[\w./?=&%,:+~-]*)?")
_SQL_READS_RE = re.compile(r"\s*(?:select|explain(?!\s+analy)|show|describe|\\d[\w+]*|\\l|\\dt|with)\b(?!.*(?:\\!|\b(?:delete|update|insert|drop|alter|create|grant|truncate|call|merge|vacuum)\s|\bprogram\b|\bpg_read|\bpg_ls|\blo_|\binto\s+(?:out|dump)file\b|\bcopy\b|\bdblink|\bload_file|;\s*\S))[^\\]*(?:\\d[\w+]*(?: \w+)?)?;?\s*", re.IGNORECASE | re.DOTALL)
_SQLITE_RE = re.compile(r"\s*(?:\.(?:tables|schema|indexes|dbinfo)(?: \w+)?|(?:select|pragma \w+|explain)\b(?!.*(?:load_extension|readfile|writefile|edit\s*\(|\battach\b))[^;]*;?)\s*", re.IGNORECASE | re.DOTALL)
_PY_READS_RE = re.compile(
    r"\s*import (?:json|sys|platform|math|datetime)(?:, ?(?:json|sys|platform|math|datetime))*;\s*print\((?:json\.load\(open\(['\"][^'\"]+['\"](?:, ?encoding=['\"][\w-]+['\"])?\)\)(?:\[['\"]?[\w@/.-]+['\"]?\]|\.keys\(\))*|"
    r"sys\.(?:version|executable|platform|version_info)|platform\.(?:platform|system|machine|python_version)\(\)|math\.\w+(?:\([\d., ]*\))?|datetime\.(?:datetime\.now|date\.today)\(\))\)\s*")
_OPEN_RE = re.compile(r"\bopen\(\s*(['\"])([^'\"]+)\1\s*(?:,\s*encoding=['\"][\w-]+['\"]\s*)?\)")
_NODE_READS_RE = re.compile(r"\s*(?:console\.log\()?require\(['\"](\./[\w./-]+\.json)['\"]\)(?:\.\w+)*\)?;?\s*")


def usual_tool(name: str, args: list[str], inside: Callable[[str], bool], again: Callable[[str, list[str]], bool], *, called: str = "") -> bool:
    """Whether this is one of the usual project tools, used in a usual way. `again` checks the command behind a wrapper."""
    low = [a.lower() for a in args]
    if name in ("gradlew", "mvnw", "gradle", "mvn"):
        plain = [a for a in args if not a.startswith("-")]
        if "/" in called and called not in ("./gradlew", "./mvnw", "gradlew", "mvnw"):
            return False
        flags = all(re.fullmatch(r"--(?:stacktrace|info|parallel|no-daemon|continue|offline|quiet|scan)|-[qoBUe]|-T\d+C?|-DskipTests(?:=true)?", a) for a in args if a.startswith("-"))
        return bool(plain) and flags and (all(_GRADLE_RE.fullmatch(p) for p in plain) if name.startswith("gradle") else all(p in _MAVEN for p in plain))
    if name in _WRAPPERS:
        if low[:1] == [_WRAPPERS[name]] and len(args) > 1 and not args[1].startswith("-"):
            return again(args[1], args[2:])
        if name == "uv" and low[:2] == ["pip", "install"]:
            return _requirements(args[2:], inside)
        return _spec(_WRAPPER_VERBS[name], name, args, inside)
    if name in ("pip", "pip3") and low[:1] == ["install"]:
        return _requirements(args[1:], inside)
    if name == "npx":
        return bool(args) and low[0] in _NPX and usual_tool(low[0], args[1:], inside, again)
    if name in ("npm", "pnpm", "yarn") and len(args) > 1:
        rest = args[1:] if low[0] in ("-r", "--recursive") else args[2:] if low[0] in ("workspace", "-w", "--workspace", "--filter", "-f") and re.fullmatch(r"@?[\w./-]+", args[1]) and ".." not in args[1] else []
        return bool(rest) and not rest[0].startswith("-") and rest[0].lower() not in ("add", "install", "i", "exec", "dlx", "publish", "config") and again(name, rest)
    if name == "docker":
        return _docker(args, low, inside, again)
    if name == "gh":
        return bool(_GH_RE.fullmatch(" ".join(a for a in args if not a.startswith("-")))) and all(re.fullmatch(r"--(?:comments|watch|log|log-failed|limit=\d+|json=[\w,]+|state=\w+)", a) for a in args if a.startswith("-"))
    if name == "cmake":
        return bool(args) and all(re.fullmatch(r"--build|--preset|--target|--parallel|--config|-[BSG]|-j\d*|\d+|-DCMAKE_(?:BUILD_TYPE|EXPORT_COMPILE_COMMANDS)=\w+|\w[\w.-]*", a) or (not a.startswith("-") and inside(a)) for a in args)
    if name == "ctest":
        return all(re.fullmatch(r"--test-dir|--output-on-failure|--preset|-[CRVNj]|-j\d+|-VV|\d+|\w[\w.-]*", a) or (not a.startswith("-") and inside(a)) for a in args)
    if name == "php":
        return bool(args) and (low[0] == "artisan" and bool(re.fullmatch(r"(?:migrate|test|route:list|(?:config|cache|view|route):clear|make:\w+)\b(?!.*--(?!filter\b|parallel\b|seed\b|force\b|step\b|compact\b|pretend\b|resource\b|api\b|migration\b|factory\b|model\b))[\w :=-]*", " ".join(low[1:]))) or low[0] == "-l" and len(args) == 2 and inside(args[1]))
    if name in ("psql", "sqlite3"):
        return _database(name, args, inside)
    if name in ("ffmpeg", "convert", "magick"):
        return _media(args, inside)
    if name == "pandoc":
        return all(re.fullmatch(r"-o|-s|--toc|--standalone|-[ft]|[a-z]{2,12}", a) or (_DOC_RE.fullmatch(a) and inside(a)) for a in args)
    if name == "kill":
        return bool(args) and all(re.fullmatch(r"%?\d{1,7}", a) and a not in ("0", "1") for a in args if a not in ("-9", "-15", "-TERM", "-INT")) and any(a.isdigit() or a.startswith("%") for a in args)
    if name == "curl":
        return _local_request(args)
    if name == "xargs":
        rest = list(args)
        while rest and re.fullmatch(r"-0|-r|-n\d*|-I|\{\}|\d+", rest[0]):
            rest.pop(0)
        return bool(rest) and rest[0] in _READS_ONLY and again(rest[0], rest[1:] or ["."])
    if name in ("python", "python3", "py") and low[:1] == ["-c"] and len(args) == 2:
        code = args[1]
        return len(code) < 400 and bool(_PY_READS_RE.fullmatch(code)) and all(inside(m.group(2)) for m in _OPEN_RE.finditer(code))
    if name == "node" and low[:1] in (["-p"], ["-e"]) and len(args) == 2:
        found = _NODE_READS_RE.fullmatch(args[1])
        return bool(found) and inside(found.group(1))
    if name in ("python", "python3", "py", "node", "tsx") and args and not args[0].startswith("-") and re.search(r"\.(?:py|m?js|cjs|ts)$", low[0]) and inside(args[0]):
        # The options after the script belong to the script.
        return all(_FLAG_RE.fullmatch(a) and _values_inside(a, inside) if a.startswith("-") else _plain(a, inside) for a in args[1:])
    return name in _VERBS and _spec(_VERBS[name], name, args, inside)


def _values_inside(arg: str, inside: Callable[[str], bool]) -> bool:
    value = arg.partition("=")[2]
    return not re.search(r"[/\\~@]|\.\.", value) or inside(value)


def _plain(arg: str, inside: Callable[[str], bool]) -> bool:
    if re.search(r"://|@[\w-]+\.\w", arg):
        return False
    return inside(arg) if re.search(r"[/\\~]|\.\.", arg) else len(arg) < 200


def _spec(verbs: str, name: str, args: list[str], inside: Callable[[str], bool]) -> bool:
    if name == "kubectl" and any(re.match(r"-[a-z]*s(?:=|$|[\w.]+:)", a) for a in args):
        return False  # another server
    if name == "meson" and len(args) > 2 and args[1] == "-C" and inside(args[2]):
        args = [args[0], *args[3:]]
    plain = [a for a in args if not a.startswith("-")]
    for a in args:
        if a.startswith("-"):
            flag = a.split("=")[0]
            if (name, flag) not in _FLAG_OK and (_BAD_FLAG_RE.match(a) or not _FLAG_RE.fullmatch(a) and not re.fullmatch(r"-[nP]{2}|-i:\d+", a)) or not _values_inside(a, inside):
                return False
        elif not (name == "bazel" and a.startswith("//")) and not _plain(a, inside):
            return False
    words = " ".join(plain)
    return (name, words) not in _HELP_LEAKS and bool(re.fullmatch(verbs, words, re.IGNORECASE))


def _requirements(args: list[str], inside: Callable[[str], bool]) -> bool:
    return args in (["-e", "."], ["."], ["-e", ".[dev]"], ["-e", ".[test]"]) or (len(args) == 2 and args[0] == "-r" and inside(args[1]) and bool(re.fullmatch(r"[\w./-]*requirements[\w.-]*\.txt", args[1])))


def _docker(args: list[str], low: list[str], inside: Callable[[str], bool], again: Callable[[str, list[str]], bool]) -> bool:
    if low[:1] == ["compose"]:
        low, args = low[1:], args[1:]
        if low[:1] in (["up"], ["down"], ["logs"], ["ps"], ["build"], ["restart"], ["stop"], ["start"], ["config"], ["top"]):
            return all(re.fullmatch(r"-d|-f|--(?:build|tail(?:=\d+)?|follow|no-cache|detach|wait|remove-orphans)|[\w-]+", a) and a != "-v" for a in args[1:]) and low[0] != "config"
    elif low[:1] in (["ps"], ["logs"], ["images"], ["version"], ["info"], ["stats"]):
        return all(re.fullmatch(r"-[af]|--(?:tail(?:=\d+)?|follow|all|no-stream)|[\w-]+", a) for a in args[1:])
    elif low[:1] == ["build"]:
        return _docker_build(args[1:], inside)
    if low[:1] == ["exec"]:
        rest = args[1:]
        while rest and rest[0] in ("-it", "-i", "-t", "-T"):
            rest = rest[1:]
        return len(rest) > 1 and bool(re.fullmatch(r"[\w-]+", rest[0])) and again(rest[1], rest[2:])
    return False


def _docker_build(args: list[str], inside: Callable[[str], bool]) -> bool:
    i = 0
    while i < len(args) - 1:
        a = args[i]
        if a in ("--no-cache", "--progress=plain"):
            i += 1
        elif a in ("-t", "--tag", "--target") and re.fullmatch(r"\w[\w:./-]*", args[i + 1]) or a in ("-f", "--file") and not args[i + 1].startswith("-") and inside(args[i + 1]):
            i += 2
        else:
            return False
    return args[-1:] == ["."] and i == len(args) - 1


def _database(name: str, args: list[str], inside: Callable[[str], bool]) -> bool:
    if name == "sqlite3":
        rest = [a for a in args if a not in ("-header", "-column", "-json", "-readonly")]
        return len(rest) == 2 and inside(rest[0]) and bool(re.search(r"\.(?:db|sqlite3?)$", rest[0])) and bool(_SQLITE_RE.fullmatch(rest[1]))
    queries, i = 0, 0
    while i < len(args):
        a, value = args[i], args[i + 1] if i + 1 < len(args) else ""
        if a in ("-h", "--host"):
            if value not in ("localhost", "127.0.0.1"):
                return False
        elif a == "-c":
            queries += 1
            if not _SQL_READS_RE.fullmatch(value):
                return False
        elif a in ("-t", "-A", "-At", "-x"):
            i += 1
            continue
        elif a not in ("-d", "-U", "-p") or not re.fullmatch(r"\w+", value):
            return False
        i += 2
    return queries > 0 and any(a in ("-h", "--host") for a in args)


def _media(args: list[str], inside: Callable[[str], bool]) -> bool:
    return bool(args) and all(
        (_MEDIA_RE.fullmatch(a) and inside(a)) or re.fullmatch(r"-[a-z][\w:-]{0,20}|[\w.%x:=,+*/'-]{1,120}", a) and not re.search(r"^@|(?:^|[\s=,'])[a-z]{2,10}:/|\ba?movie\b|\b(?:subtitles|ass|frei0r|ladspa|lv2|sendcmd|asendcmd|zmq|azmq|arnndn|drawtext|lut3d|metadata|psnr|ssim|dnn\w*)\b|\bfile\b|\btextfile\b|^(?:msl|url|https?|ftp|ephemeral|label|text|concat|tcp|udp|data|pango|caption|mvg|svg|inline|clipboard|x|win|scan|screenshot|vid|show|gopher|sftp|rtmp|rtsp|srt|pipe|fd|crypto|cache|subfile|async|hls):|\.\.|^/", a, re.IGNORECASE)
        and not (re.search(r"/", a) and not re.search(r"[=:]", a)) for a in args)


def _local_request(args: list[str]) -> bool:
    asked, i = 0, 0
    while i < len(args):
        a, value = args[i], args[i + 1] if i + 1 < len(args) else ""
        if a in ("-X", "--request"):
            if value.upper() not in ("GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS"):
                return False
        elif a in ("-H", "--header", "-d", "--data", "--json", "--data-raw"):
            if "@" in value[:1] or "$" in value or len(value) > 2000 or value.lower().startswith("host:"):
                return False
        elif re.fullmatch(r"-[sSfiIv]{1,5}|--silent|--fail|--include", a):
            i += 1
            continue
        elif found := _LOCAL_URL_RE.fullmatch(a):
            if (found.group(1) or "80").lstrip("0") in _BAD_PORTS or "%" in a and "%2e" in a.lower():
                return False
            asked += 1
            i += 1
            continue
        else:
            return False
        i += 2
    return asked == 1
