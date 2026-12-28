"""Keys and passwords in text that is about to leave, and usual text that looks like them. Every value here is made up.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import time
import unittest

from lumiel_guard.detector import _redact_alert_text
from lumiel_guard.egress import find_secrets

A = "Zk9Qw3Er7Ty2Ui8Op4As6Df1Gh5Jk0LzXcVbNm"
H = "0123456789abcdef"
LEAKS = {
    "openai": "sk-proj-" + A + "T3BlbkFJ" + A,
    "anthropic": "sk-ant-api03-" + A * 2,
    "github": "ghp_" + A[:36],
    "github_fg": "github_pat_" + "11ABCDEFG0" + A + "_" + A,
    "gitlab": "glpat-" + A[:20],
    "slack": "xoxb-" + "123456789012-123456789012-" + A[:24],
    "stripe": "sk_live_" + A[:24],
    "aws": "AKIA" + "IOSFODNN7ABCDEFG",
    "google": "AIza" + A[:35],
    "npm": "npm_" + A[:36],
    "hf": "hf_" + A[:34],
    "pypi": "pypi-AgEIcHlwaS5vcmc" + A,
    "sendgrid": "SG." + A[:22] + "." + (A + A)[:43],
    "twilio": "SK" + H * 2,
    "discord": "MTA" + A[:21] + ".Gabcde." + A[:38],
    "telegram": "123456789:AA" + A[:33],
    "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + A,
    "pem": '-----BEGIN OPENSSH PRIVATE ' + 'KEY-----\n' + A,
    "dburl": "postgres://admin:" + "S3cr3tPwd99@db.internal:5432/x",
    "mongo": "mongodb+srv://u:" + "Pa55w0rdLong@c.mongodb.net",
    "basic": "https://user:" + "hunter2pass@host.acme.io/x",
    "envline": "API_KEY=" + A,
    "awssecret": "aws_secret_access_key = " + (A + A)[:40],
    "azure": "AccountKey=" + (A + A + A)[:86] + "==",
    "digitalocean": "dop_v1_" + H * 4,
    "linear": "lin_api_" + (A + A)[:40],
    "notion": "ntn_" + (A + A)[:46],
    "vercel": "vcp_" + A,
    "supabase": "sbp_" + H * 2 + "01234567",
    "cloudflare": "CLOUDFLARE_API_TOKEN=" + (A + A)[:40],
    "heroku": "HRKU-" + A,
    "groq": "gsk_" + (A + A)[:52],
    "xai": "xai-" + (A * 3)[:80],
    "openrouter": "sk-or-v1-" + H * 4,
    "password": "password: " + "Tr0ub4dor&3xyz",
    "firebase": "AAAA" + A[:7] + ":APA91b" + (A * 4)[:134],
    "shopify": "shpat_" + H * 2,
    "docker": "dckr_pat_" + A[:27],
    "figma": "figd_" + (A + A)[:40],
    "databricks": "dapi" + H * 2,
    "json": '{"client_secret": "' + A[:32] + '"}',
    "yaml": "db_password: 'Winter2024!'",
    "export": "export DATADOG_API_KEY=" + H * 2,
    "php": "$secret = '" + A[:24] + "';",
    "redis": "redis://:" + "q8Zr5tYp@cache.acme.io:6379",
    "spoken": "the wifi password is Tr0ub4dor3",
    "table": "| api_key | " + A + " |",
    "xml": "<password>Tr0ub4dor3x</password>",
}
HARMLESS = [
    "commit 3f2a9c1d8e7b6a5f4c3d2e1f0a9b8c7d6e5f4a3b",
    "id 550e8400-e29b-41d4-a716-446655440000",
    "sha256:"+H*4,"password: ********",
    "API_KEY=your_api_key_here",
    "API_KEY=<token>",
    "postgres://user:password@localhost:5432/dev",
    "set the token in settings",
    "https://example.com/a?b=c",
    "data:image/png;base64,"+A*4,"const token = getToken()",
    "password: string",
    "PASSWORD=changeme",
    "sk-learn is a library",
    "integrity sha512-"+(A*3)[:86]+"==",
    "api_key = os.environ['API_KEY']",
    "tel 123456789:00",
    "SECRET_KEY=test",
    "eyJ is the start of a JWT",
    "AWS_REGION=eu-west-1",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"+A,"token: null",
    "PASSWORD_MIN_LENGTH=12",
    "password reset link sent",
    '{"nextPageToken": "CAUQAA'+A+'"}',
    "page_token="+A,"csrf_token: "+A,"secretName: my-app-secret-v2-prod",
    "token: color-primary-500-hover",
    "postgres://app:${DB_PASSWORD}@db.acme.io/x",
    "tokenCount: 123456789012",
    "public_key: "+A,"password = input('Password: ')",
    "credentials: include",
    "secret: process.env.SESSION_SECRET",
    "const passwordHash = await bcrypt.hash(password, 10)",
    "mysql://root:root@mysql/app",
    "tokens: [1024, 2048, 4096]",
    "api_key: str = Field(...)",
    "git@github.com:acme/app.git",
    "token_type=bearer",
    "Password must have 8 characters and 1 number",
    "apiKey: config.apiKey2024Prod",
    "key-value store",
    "figma.com/file/"+A,"passwordField.value = formState.Password1",
]


class TestSecretFormats(unittest.TestCase):
    def test_found(self) -> None:
        for name, text in LEAKS.items():
            with self.subTest(name=name):
                self.assertTrue(find_secrets(f"note {text} end"))

    def test_harmless(self) -> None:
        for text in HARMLESS:
            with self.subTest(text=text):
                self.assertEqual(find_secrets(text), "")

    def test_an_alert_does_not_repeat_a_key(self) -> None:
        for name in ("gitlab", "stripe", "npm", "databricks"):
            with self.subTest(name=name):
                self.assertNotIn(LEAKS[name][-12:], _redact_alert_text("found " + LEAKS[name]))

    def test_long_text_is_quick(self) -> None:
        for piece in ("password=", "postgres://a:b", "secret ", "-", "A", "x://"):
            started = time.process_time()
            find_secrets(piece * (100_000 // len(piece)))
            self.assertLess(time.process_time() - started, 5, piece)


if __name__ == "__main__":
    unittest.main()
