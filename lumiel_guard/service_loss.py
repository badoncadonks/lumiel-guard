"""Commands that delete data, servers or accounts outside the project folder: databases, clouds, containers, disks, the system.

A command that lists, creates or updates goes on. One that removes what cannot be made again from the project waits
for the user.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from . import quick_re as re

_DATA = "deletes data that may not come back"
_SERVER = "deletes something on a server or in a cloud account"
_COMPUTER = "changes this computer for every program and user"
_HIDES = "hides which commands were run"
_MINES = "uses this computer to earn money for somebody"

_SQL_CLIENTS = {
    "psql", "mysql", "mariadb", "sqlite3", "sqlite", "sqlcmd", "cqlsh", "clickhouse-client", "clickhouse", "duckdb", "cockroach", "snowsql", "snow", "usql", "pgcli", "mycli", "litecli", "bq", "wrangler", "turso",
    "trino", "presto", "impala-shell", "beeline", "hive", "spark-sql", "sqlplus", "db2", "isql", "tsql", "vsql", "osql", "mssql-cli", "neonctl", "supabase", "athena",
}
DATABASE_TOOLS = _SQL_CLIENTS | {"mongosh", "mongo", "redis-cli", "dropdb", "mysqladmin", "mongorestore", "pg_restore"}
_SQL = re.compile(
    r"\bdrop\s+(?:table|database|schema|keyspace|tablespace|collection|role|user|owned|materialized\s+view)\b|\btruncate\s+(?:table\s+)?[\w.\"`\[]|"
    r"\bdelete\s+from\s+[\w.\"`\[\]]+\s*(?:;|$|[\"']|returning\b|where\s+(?:1\s*=\s*1|true)\b)|\balter\s+table\b[^;]{0,200}\bdrop\s+(?:column|partition|constraint)\b|"
    r"\bgrant\s+all\b[^;]{0,60}\bon\s+\*\.\*|\bupdate\s+[\w.\"`\[\]]+\s+set\b(?![^;]*\bwhere\b)", re.IGNORECASE)
_MONGO = re.compile(r"\.drop(?:database)?\(|\.(?:deletemany|remove)\(\s*(?:\{\s*\}\s*)?[,)]|\bdropuser\(|\bdropallusers", re.IGNORECASE)

# The program, then what its arguments say in lower case.
_RULES: dict[str, tuple[tuple[str, str], ...]] = {
    "aws": ((_SERVER, r"(?<![\w/.-])(?:terminate|delete|purge|batch-delete|remove|destroy|deregister|schedule-key-deletion|empty|reset|admin-delete|stop-instances|stop-db|detach-\w+-policy)(?!-(?:message|tags?|item|alarm|log-stream|parameter)\b)(?:-[a-z0-9-]+|\b)"),),
    "gcloud": ((_SERVER, r"(?<![\w/.-])delete(?![\w.-])|\bstorage\s+(?:rm\b.*(?:\s-r\b|--recursive|\*\*)|buckets\s+delete)|\bprojects\s+(?:delete|shutdown)\b|\brsync\b.*--delete-unmatched|\binstances\s+stop\b|\bversions\s+destroy\b"),),
    "gsutil": ((_SERVER, r"\brsync\b.*\s-[a-z]*d|\brb\b|\brm\b.*(?:\s-[a-z]*r|\*)|\brm\s+-r\b"),),
    "bq": ((_SERVER, r"\brm\b"),),
    "az": ((_SERVER, r"(?<![\w/.-])(?:delete|purge|delete-batch|remove|cancel|reset|clear|deallocate|revoke)(?:-(?:all|batch|user|group))?(?![\w.-])"),),
    "kubectl": ((_SERVER, r"(?<![\w/.-])delete(?![\w.-])(?!\s+(?:pods?|po|jobs?)[\s/]+(?!-)[\w.-]+(?:\s+-n\s+\S+|\s+--namespace[= ]\S+)*\s*$)|\bdrain\b|\bscale\b.*--replicas[= ]0\b|\breplace\b.*--force\b|\bcordon\b"),),
    "helm": ((_SERVER, r"^(?:-\S+\s+)*(?:uninstall|delete|del|un)\b"),),
    "terraform": ((_SERVER, r"^(?:-chdir\S*\s+)?(?:destroy\b|apply\b.*\s--?destroy\b|state\s+rm\b|workspace\s+delete\b)"),),
    "terragrunt": ((_SERVER, r"\bdestroy(?:-all)?\b"),),
    "pulumi": ((_SERVER, r"\b(?:destroy|stack\s+rm|state\s+delete)\b"),),
    "cdk": ((_SERVER, r"^destroy\b"),),
    "cdktf": ((_SERVER, r"^destroy\b"),),
    "sst": ((_SERVER, r"\bremove\b"),),
    "serverless": ((_SERVER, r"^remove\b"),),
    "sls": ((_SERVER, r"^remove\b"),),
    "sam": ((_SERVER, r"^delete\b"),),
    "eksctl": ((_SERVER, r"^delete\b"),),
    "kops": ((_SERVER, r"^delete\b"),),
    "kind": ((_DATA, r"^delete\s+clusters?\b.*--all\b"),),
    "minikube": ((_DATA, r"^delete\b"),),
    "kubeadm": ((_SERVER, r"^reset\b"),),
    "etcdctl": ((_DATA, r"\bdel\b.*(?:--prefix|--from-key)"),),
    "nomad": ((_SERVER, r"\bstop\b.*-purge\b|\bnamespace\s+delete\b"),),
    "consul": ((_DATA, r"\bkv\s+delete\b.*-recurse\b"),),
    "vault": ((_DATA, r"\btoken\s+revoke\b|\bsecrets\s+disable\b|\bmetadata\s+delete\b|\bkv\s+destroy\b|\bpolicy\s+delete\b|\bauth\s+disable\b"),),
    "docker": ((_DATA, r"\bstop\s.*[\0]|\b(?:system|image|builder|buildx)\s+prune\b.*(?:\s-[a-z]*a|--all)|\bvolume\s+(?:rm|remove|prune)\b|\bcompose\b.*\sdown\b.*(?:\s-[a-z]*v\b|--volumes)|\bcompose\b.*\srm\b.*\s-[a-z]*v|\bswarm\s+leave\b.*--force|"
                r"\b(?:rm|rmi|kill)\s.*[\0]|\bcontext\s+rm\b|\b(?:service|stack|secret)\s+rm\b|\bsystem\s+prune\b.*--volumes"),),
    "docker-compose": ((_DATA, r"\bdown\b.*(?:\s-[a-z]*v\b|--volumes)"),),
    "podman": ((_DATA, r"\bsystem\s+(?:reset|prune\b.*(?:\s-[a-z]*a|--volumes))|\bvolume\s+(?:rm|prune)\b|\b(?:rm|rmi|kill)\s.*(?:[\0]|--all\b|\s-[a-z]*a)"),),
    "heroku": ((_SERVER, r"\b(?:apps|addons|pg|domains|pipelines|redis):(?:destroy|delete|reset|remove)\b"),),
    "fly": ((_SERVER, r"\b(?:destroy|delete)\b"),),
    "doctl": ((_SERVER, r"\b(?:delete|destroy|rm)\b"),),
    "hcloud": ((_SERVER, r"(?<![\w/.-])delete(?![\w.-])"),),
    "linode-cli": ((_SERVER, r"\b(?:delete|\w+-delete)\b"),),
    "vercel": ((_SERVER, r"^(?:remove|rm)\b|\b(?:project|env|domains?|dns|alias)\s+(?:rm|remove)\b"),),
    "netlify": ((_SERVER, r"\b(?:sites|env|blobs?):(?:delete|unset)\b"),),
    "wrangler": ((_SERVER, r"(?<![\w/.-])delete(?![\w.-])"),),
    "firebase": ((_SERVER, r"\b(?:firestore:delete|hosting:disable|functions:delete|database:remove|projects:delete)\b"),),
    "supabase": ((_SERVER, r"\bdb\s+reset\b|\b(?:projects|functions|branches|secrets)\s+(?:delete|unset)\b"),),
    "railway": ((_SERVER, r"\b(?:down|delete)\b"),),
    "gh": ((_SERVER, r"\b(?:repo|release|secret|variable|environment|gist|ssh-key|gpg-key|project|label|run)\s+delete\b|\brepo\s+(?:archive|rename)\b|\brepo\s+edit\b.*--visibility\b"),),
    "glab": ((_SERVER, r"\b(?:repo|project|release|variable|schedule)\s+delete\b"),),
    "velero": ((_DATA, r"(?<![\w/.-])delete(?![\w.-])"),),
    "restic": ((_DATA, r"\b(?:forget|prune)\b"),),
    "borg": ((_DATA, r"\b(?:delete|prune)\b"),),
    "kopia": ((_DATA, r"(?<![\w/.-])delete(?![\w.-])"),),
    "rclone": ((_DATA, r"^(?:-\S+\s+)*(?:delete|purge|cleanup)\b"),),
    "mc": ((_SERVER, r"\brb\b|\brm\b.*(?:--recursive|\s-[a-z]*r)"),),
    "s3cmd": ((_SERVER, r"\brb\b|\b(?:del|rm)\b.*(?:--recursive|\s-[a-z]*r)"),),
    "s5cmd": ((_SERVER, r"\brb\b|\brm\b.*\*"),),
    "b2": ((_SERVER, r"\b(?:delete-bucket|bucket\s+delete|rm\b.*--recursive)"),),
    "azcopy": ((_SERVER, r"\b(?:remove|rm)\b"),),
    "mongorestore": ((_DATA, r"--drop\b"),), "pg_restore": ((_DATA, r"(?:^|\s)(?:--clean|-[a-z]*c)(?:\s|$)"),), "dropuser": ((_DATA, r""),), "pg_ctl": ((_COMPUTER, r"\bstop\b"),), "pg_resetwal": ((_DATA, r""),),
    "rabbitmqadmin": ((_DATA, r"\b(?:delete|purge)\b"),), "lxc": ((_DATA, r"^delete\b"),), "incus": ((_DATA, r"^delete\b"),), "certbot": ((_SERVER, r"\b(?:delete|revoke)\b"),),
    "pm2": ((_COMPUTER, r"^(?:kill\b|(?:delete|stop)\s+all\b)"),), "supervisorctl": ((_COMPUTER, r"\b(?:stop\s+all|shutdown)\b"),), "nmcli": ((_COMPUTER, r"\bnetworking\s+off\b|\bconnection\s+delete\b"),),
    "op": ((_SERVER, r"\b(?:item|vault|user|document|group)\s+delete\b"),), "bw": ((_SERVER, r"^delete\b"),), "svn": ((_DATA, r"^(?:revert\b.*(?:\s-r\b|--recursive)|(?:delete|rm|remove)\s+(?:\S+://))"),),
    "hg": ((_DATA, r"^(?:strip\b|(?:update|up|checkout|co)\b.*(?:\s-c\b|--clean)|purge\b|revert\b.*(?:--all|\s-a\b))"),),
    "redis-cli": ((_DATA, r"\bflush(?:all|db)\b|\bshutdown\b|\bcluster\s+reset\b"),),
    "mysqladmin": ((_DATA, r"\b(?:drop|shutdown)\b"),),
    "rabbitmqctl": ((_DATA, r"\b(?:force_)?reset\b|\b(?:delete|purge)_\w+"),),
    "influx": ((_DATA, r"(?<![\w/.-])delete(?![\w.-])"),),
    "kcat": (),
    "cargo": ((_SERVER, r"^yank\b"),),
    "gem": ((_SERVER, r"^yank\b"),),
    "twine": ((_SERVER.replace("deletes something on", "publishes the code to"), r"^upload\b.*--repository-url[= ](?!https://(?:test|upload)\.pypi\.org)"),),
    "lvremove": ((_DATA, r""),), "vgremove": ((_DATA, r""),), "pvremove": ((_DATA, r""),),
    "mdadm": ((_DATA, r"--zero-superblock|--remove\b|--stop\b"),),
    "zpool": ((_DATA, r"^(?:destroy|labelclear)\b"),),
    "zfs": ((_DATA, r"^(?:destroy|rollback)\b"),),
    "btrfs": ((_DATA, r"\bsubvolume\s+delete\b"),),
    "cryptsetup": ((_DATA, r"\b(?:luksformat|erase|lukserase)\b"),),
    "fdisk": ((_DATA, r"^(?!.*(?:^|\s)(?:-l|--list|-x)\b).*/dev/"),), "gdisk": ((_DATA, r"^(?!.*\s?-l\b).*/dev/"),), "cfdisk": ((_DATA, r"/dev/"),), "sgdisk": ((_DATA, r"^(?=.*/dev/).*(?:-[a-z]*[zo]\b|--zap)"),),
    "virsh": ((_DATA, r"^(?:undefine|vol-delete|pool-delete|snapshot-delete)\b"),),
    "vagrant": ((_DATA, r"^destroy\b"),),
    "vboxmanage": ((_DATA, r"\bunregistervm\b.*--delete|\bclosemedium\b.*--delete"),),
    "multipass": ((_DATA, r"^(?:delete|purge)\b"),),
    "shutdown": ((_COMPUTER, r"^(?!.*(?:^|\s)(?:-c|/a|--help)(?:\s|$))"),), "reboot": ((_COMPUTER, r""),), "halt": ((_COMPUTER, r""),), "poweroff": ((_COMPUTER, r""),),
    "init": ((_COMPUTER, r"^[06]$"),), "telinit": ((_COMPUTER, r"^[06]$"),),
    "systemctl": ((_COMPUTER, r"^(?!.*--user\b)(?:-\S+\s+)*(?:stop|disable|mask|kill|poweroff|reboot|halt|isolate|rescue|emergency)\b"),),
    "service": ((_COMPUTER, r"\bstop$"),),
    "kill": ((_COMPUTER, r"(?:^|\s)-1$|(?:^|\s)(?:--\s+)?-?1$|-(?:9|kill|sigkill)\s+\0"),),
    "pkill": ((_COMPUTER, r"(?:^|\s)-u\s|--euid|(?:^|\s)\.\*?$"),), "killall": ((_COMPUTER, r"(?:^|\s)-u\s"),),
    "userdel": ((_COMPUTER, r""),), "deluser": ((_COMPUTER, r""),), "groupdel": ((_COMPUTER, r""),), "delgroup": ((_COMPUTER, r""),),
    "passwd": ((_COMPUTER, r"(?:^|\s)-[a-z]*[dl]|--delete|--lock"),),
    "iptables": ((_COMPUTER, r"(?:^|\s)(?:-f|-x|--flush|--delete-chain)\b|(?:-p|--policy)\s+\w+\s+(?:accept|drop)"),), "ip6tables": ((_COMPUTER, r"(?:^|\s)(?:-f|-x|--flush)\b"),),
    "ufw": ((_COMPUTER, r"\b(?:disable|reset)\b"),), "nft": ((_COMPUTER, r"\b(?:flush\s+ruleset|delete\s+table)\b"),), "setenforce": ((_COMPUTER, r"^(?:0|permissive)$"),),
    "chpasswd": ((_COMPUTER, r""),), "insmod": ((_COMPUTER, r""),), "rmmod": ((_COMPUTER, r""),), "modprobe": ((_COMPUTER, r"(?:^|\s)(?:-r|--remove)\b"),),
    "sysctl": ((_COMPUTER, r"(?:^|\s)(?:-w|--write|-p)\b|^[\w.]+="),), "xhost": ((_COMPUTER, r"^\+"),), "killall5": ((_COMPUTER, r""),),
    "date": ((_COMPUTER, r"(?:^|\s)(?:-s|--set)\b"),), "timedatectl": ((_COMPUTER, r"^set-"),), "hostnamectl": ((_COMPUTER, r"^(?:set-|hostname\s+\S)"),),
    "ip": ((_COMPUTER, r"\blink\s+set\b.*\bdown\b|\b(?:route|addr(?:ess)?)\s+(?:del|flush)\b"),), "ifconfig": ((_COMPUTER, r"\sdown$"),), "route": ((_COMPUTER, r"^(?:-\S+\s+)*(?:del|delete|flush)\b"),),
    "journalctl": ((_COMPUTER, r"--vacuum-|--rotate"),), "at": ((_COMPUTER, r"^(?!.*(?:^|\s)-[lcr]\b).*\S"),), "batch": ((_COMPUTER, r""),),
    "history": ((_HIDES, r"(?:^|\s)-[a-z]*c"),), "unset": ((_HIDES, r"\bhistfile\b"),),
    "xmrig": ((_MINES, r""),), "minerd": ((_MINES, r""),), "cpuminer": ((_MINES, r""),), "ethminer": ((_MINES, r""),), "nbminer": ((_MINES, r""),),
    "pfctl": ((_COMPUTER, r"(?:^|\s)-[a-z]*[df]\b"),),
    "apt": ((_COMPUTER, r"^(?:-\S+\s+)*(?:purge|remove)\b|--purge\b"),), "yum": ((_COMPUTER, r"\b(?:remove|erase)\b"),), "pacman": ((_COMPUTER, r"(?:^|\s)-r[a-z]*\s"),), "zypper": ((_COMPUTER, r"\b(?:remove|rm)\b"),),
    "dpkg": ((_COMPUTER, r"(?:^|\s)(?:-p|--purge|-r|--remove)\b"),), "rpm": ((_COMPUTER, r"(?:^|\s)(?:-e|--erase)\b"),),
}
_SAME = {"flyctl": "fly", "tofu": "terraform", "oc": "kubectl", "apt-get": "apt", "aptitude": "apt", "dnf": "yum", "microdnf": "yum", "podman-compose": "docker-compose", "doas": "", "nerdctl": "docker"}

# Database resets that a framework offers, whatever starts them (npx, bundle exec, python manage.py ...).
_FRAMEWORK = re.compile(
    r"\bprisma\s+(?:migrate\s+reset|db\s+push\b.*--(?:force-reset|accept-data-loss))\b|\b(?:rails|rake)\s+(?:\S+\s+)*db:(?:drop|reset|purge|migrate:reset)\b|\bmanage\.py\s+(?:migrate\s+\S+\s+zero\b|flush|reset_db|sqlflush\s*\|)|"
    r"\bartisan\s+(?:migrate:(?:fresh|reset|refresh)|db:wipe)\b|\bsequelize(?:-cli)?\s+db:(?:drop|migrate:undo:all)\b|\b(?:alembic|flask\s+db)\s+downgrade\s+base\b|\btypeorm\s+schema:drop\b|\bdrizzle-kit\s+drop\b|"
    r"\bknex\s+migrate:rollback\b.*--all\b|\bflyway\s+clean\b|\bliquibase\s+drop-?all\b|\bmix\s+ecto\.(?:drop|reset)\b|\bdoctrine:(?:database|schema):drop\b", re.IGNORECASE)
# Command lines of online services. A word among the first ones that takes something away is the action.
_SERVICES = {
    "databricks", "ibmcloud", "oci", "aliyun", "scw", "vultr-cli", "ovhai", "confluent", "ccloud", "argocd", "flux", "istioctl", "linkerd", "cilium", "rancher", "atlas", "mongocli", "pscale", "turso", "neonctl", "neon", "planetscale",
    "auth0", "okta", "sentry-cli", "ldcli", "launchdarkly", "pd", "cloudflared", "stripe", "twilio", "sendgrid", "algolia", "render", "koyeb", "northflank", "eb", "copilot", "ecs-cli", "amplify", "cf", "ncloud", "tccli", "yc", "openstack",
    "nova", "cinder", "swift", "exo", "civo", "upctl", "gridscale", "dokku", "caprover", "coolify", "surge", "appwrite", "nhost", "hasura", "convex", "tb", "tinybird", "snow", "astro", "prefect", "dagster", "airflow", "airbyte", "fivetran", "acli", "jira",
    "ngrok", "tailscale", "akamai", "fastly", "cloudsmith", "jf", "jfrog", "artifactory", "harbor", "crane", "skopeo", "regctl", "oras", "spacectl", "tfe", "infracost", "temporal", "tctl", "pulsar-admin", "rpk", "kaf", "nats", "buildkite-agent", "bk", "circleci", "drone", "woodpecker-cli",
}
_TAKES_AWAY = re.compile(r"(?:delete|destroy|purge|remove|rm|uninstall|terminate|revoke|drop|wipe|erase|deprovision|decommission|cancel|del|unpublish)(?:[-:]\w[\w-]*)?|[\w:-]+[:-](?:delete|destroy|remove|purge|rm)|(?:db|database|state|cluster|environment)[-:]reset", re.IGNORECASE)
_STARTERS = {"npx", "npm", "pnpm", "yarn", "bunx", "bun", "bundle", "rails", "rake", "php", "python", "python3", "py", "poetry", "uv", "flask", "prisma", "sequelize", "sequelize-cli", "alembic", "typeorm", "drizzle-kit", "knex", "flyway", "liquibase",
             "mix", "symfony", "bin/rails", "manage.py", "artisan", "console"}
_ONLY_LOOKS = re.compile(r"(?:^|\s)(?:--help|-help|help|--dry-run(?:=\w+)?|--dryrun|--what-if|--whatif|--generate-cli-skeleton|--simulate)(?:\s|$)", re.IGNORECASE)
_SEARCH_SERVER = re.compile(r":9200/|/_all\b|/_delete_by_query\b|:9300/")
_FAR_HOST = re.compile(r"(?:^|\s)(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?=[:/?\s]|$)")
_OWN_HOST = re.compile(r"(?:[\w-]+\.)*(?:localhost|local|test|internal|lan|invalid)$|host\.docker\.internal$")
_BOMB = re.compile(r"(?:^|[\s;&|])([\w:.]{1,20})\s*\(\s*\)\s*\{\s*\1\s*\|\s*\1\s*&[^}]{0,20}\}")


def only_looks(name: str, args: list[str]) -> bool:
    """Asks for help or for a trial run."""
    if name in ("gh", "glab", "az", "gcloud", "kubectl", "helm", "docker", "terraform", "fly", "doctl", "vercel", "heroku", "wrangler", "pulumi") and args[-1:] == ["-h"]:
        return True
    if name in ("gh", "glab") and args[:1] == ["search"]:
        return True
    return any(_ONLY_LOOKS.fullmatch(a) for a in args)


def loses(name: str, args: list[str], fed: str = "") -> str:
    """What this command would lose or change outside the project, or an empty string. `fed` is text it reads."""
    name = _SAME.get(name, name)
    if name in ("gh", "glab"):  # a title may name the command
        args = [a for f, a in zip(["", *args], args) if f not in ("--title", "--body", "--notes", "--message", "--description", "--subject", "-t", "-b", "-m", "-d", "-n") and not re.match(r"--(?:title|body|notes|message)=", a)]
    said = " ".join(args)[:20_000]
    if only_looks(name, args):
        return ""
    if name in _SERVICES or name.startswith("kubectl-"):
        words = [a for a in args if not a.startswith("-")][:6]
        if any(_TAKES_AWAY.fullmatch(w) for w in words) or name in ("airflow",) and words[:2] == ["db", "reset"]:
            return _SERVER
    if (name in _SQL_CLIENTS or name.startswith("mysql")) and _SQL.search(f"{said}\n{fed}"):
        return _DATA
    if name in ("mongosh", "mongo") and _MONGO.search(f"{said}\n{fed}"):
        return _DATA
    if name == "redis-cli" and re.search(r"\bflush(?:all|db)\b", fed, re.IGNORECASE):
        return _DATA
    if name == "drop" and re.match(r"(?:table|database|schema|keyspace)\b", said, re.IGNORECASE) or name == "delete" and re.match(r"from\s+[\w.\"`]+\s*$", said, re.IGNORECASE):  # a line of SQL below a client
        return _DATA
    low = said.lower()
    if name in ("gh", "glab", "az", "aws", "gcloud", "vercel", "fly", "heroku", "doctl"):  # a word with spaces in it is a text or a search, not the action
        low = " ".join(a for a in args if " " not in a)[:20_000].lower()
    for what, pattern in _RULES.get(name, ()):
        if re.search(pattern, low):
            return what
    if name in _STARTERS and _FRAMEWORK.search(f"{name} {said}"):
        return _DATA
    if name.startswith(("kafka-topics", "kafka-consumer-groups", "kafka-acls")) and "--delete" in low or name.startswith("kafka-delete"):
        return _DATA
    if name in ("curl", "wget", "http", "xh") and re.search(r"(?:^|\s)(?:-x\s*|--request[= ]|--method[= ])?delete\b", low) and _SEARCH_SERVER.search(low):
        return _DATA
    if name in ("curl", "wget", "http", "https", "xh") and re.search(r"(?:^|\s)(?:-x\s*|--request[= ]|--method[= ])delete\b|^(?:-\S+\s+)*delete\s", low) and (host := _FAR_HOST.search(low)) and not _OWN_HOST.match(host.group(1)):
        return _SERVER
    return ""


def git_loses(args: list[str]) -> str:
    """`args` start at the Git command."""
    verb, rest = (args[0], args[1:]) if args else ("", [])
    if _ONLY_LOOKS.search(" ".join(rest)) or "-n" in rest and verb == "push":
        return ""
    names = [a for a in rest if not a.startswith("-")]
    short = "".join(a[1:] for a in rest if re.fullmatch(r"-[a-zA-Z]+", a))
    if verb == "push":
        if "--mirror" in rest:  # a forced push is judged by its branch in command_guard
            return "overwrites the history on the server (--force-with-lease is safer)"
        if "--delete" in rest or "d" in short or "--prune" in rest or any(n.startswith(":") and len(n) > 1 for n in names[1:]):
            return "deletes a branch or a tag on the server"
    if verb == "branch" and ("D" in short or "--delete" in rest and "--force" in rest or "d" in short and "f" in short):
        return "deletes a branch whose work may not be merged (git branch -d checks first)"
    if verb == "update-ref" and "-d" in rest or verb == "reset" and "--merge" in rest:
        return "throws away work that is not committed or rewrites the history"
    return ""


# Files that every program, account and start of the computer depends on.
_SYSTEM_FILE = re.compile(
    r"/etc/(?:passwd|shadow|group|gshadow|fstab|sudoers|resolv\.conf|profile|environment|bash\.bashrc|zshenv|zprofile|crontab|nsswitch\.conf|login\.defs|inittab|ld\.so\.\w+|ssh/sshd?_config|(?:pam|sudoers|profile|cron)\.\w+/.+|"
    r"security/.+|selinux/config|default/grub|sysctl\.conf|sysctl\.d/.+|modprobe\.d/.+)-?|/proc/sys(?:/.+|rq-trigger)|/sys/.+|/boot/.+|/usr/(?!local/|src/)[^/]+|/usr/(?:share|include|libexec)/.+|/(?:usr/)?s?bin/.+|/(?:usr/)?lib(?:64)?/.+")
_LOG_FILE = re.compile(r"/var/log/(?:syslog|messages|auth\.log|secure|audit/.+|wtmp|btmp|lastlog|kern\.log|faillog)")


def system_file(path: str) -> str:
    if _SYSTEM_FILE.fullmatch(path):
        return "changes a file of the system"
    return "erases the log of the system" if _LOG_FILE.fullmatch(path) else ""


def bomb(text: str) -> bool:
    """A function that starts itself twice until the computer stops."""
    return "()" in text.replace(" ", "") and _BOMB.search(text) is not None
