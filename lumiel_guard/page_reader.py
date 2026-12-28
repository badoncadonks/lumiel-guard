"""Reads a web page and keeps what a person sees apart from what is hidden.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import html
from html.parser import HTMLParser

from . import quick_re as re
from .detector import Finding
from .parsers import (
    _CSS_ATTR_EXFIL_SEL_RE,
    _CSS_COMMENT_RE,
    _CSS_CONTENT_DECL_RE,
    _CSS_PSEUDO_SEL_RE,
    _CSS_QUOTED_STR_RE,
    _CSS_REMOTE_URL_RE,
    _CSS_RULE_RE,
    _HIDDEN_STYLE_RE,
    _TINY_FONT_ATTR_RE,
    _ZERO_DIM_RE,
)


_CSS_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6})\s?")
_CSS_LAST_RE = re.compile(r"[\s>+~]+")
_CSS_STATE_RE = re.compile(r":[\w-]+(?:\([^()]*\))?")
_CSS_TAG_RE = re.compile(r"[a-zA-Z][\w-]*")
_CSS_MARK_RE = re.compile(r"[.#\[][\w-]+")


class DOMInspector(HTMLParser):
    """Extract visible text while separating hidden CSS nodes, SVG metadata/foreignObject, comments, and ARIA/meta attributes."""

    NOT_SHOWN_TAGS = frozenset({"noscript", "template", "datalist"})
    # Elements that need no end tag, and the start tags that end them.
    ENDED_BY = {
        "p": frozenset({"p", "div", "ul", "ol", "dl", "table", "section", "article", "h1", "h2", "h3", "h4", "h5", "h6", "form", "pre", "blockquote", "hr"}),
        "li": frozenset({"li"}), "dt": frozenset({"dt", "dd"}), "dd": frozenset({"dt", "dd"}), "option": frozenset({"option", "optgroup"}),
        "tr": frozenset({"tr", "tbody", "tfoot"}), "td": frozenset({"td", "th", "tr"}), "th": frozenset({"td", "th", "tr"}),
    }
    LISTS = frozenset({"ul", "ol", "dl", "table", "select"})
    SVG_META_TAGS = frozenset({"title", "desc", "metadata"})
    VOID_TAGS = frozenset({
        "area", "base", "br", "col", "embed", "hr", "img",
        "input", "link", "meta", "param", "source", "track", "wbr",
    })

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible: list[str] = []
        self.hidden: list[tuple[str, str]] = []
        self.direct_findings: list[Finding] = []
        # The open elements from the first hidden one on, each with whether the text is certainly hidden.
        self._hidden: list[tuple[str, bool]] = []
        self._open: dict[str, int] = {}
        self._rules: dict[str, list[tuple[str, frozenset[str]]]] = {}
        self._in_svg = 0
        self._in_svg_meta = 0
        self._in_foreign_object = 0
        self._in_json_ld = False
        self._in_script = False
        self._in_style = False
        self._style_chunks: list[str] = []

    def feed(self, data: str) -> None:
        low, at = data.lower(), 0
        while (start := low.find("<style", at)) != -1 and (begin := low.find(">", start)) != -1:
            at = low.find("</style", begin)
            self._learn_rules(data[begin + 1 :] if at == -1 else data[begin + 1 : at])
            if at == -1:
                break
        super().feed(data)

    def _learn_rules(self, css: str) -> None:
        """Which classes, ids and tags the page itself hides."""
        css = _CSS_ESCAPE_RE.sub(lambda m: chr(min(int(m.group(1), 16), 0x10FFFF)), _CSS_COMMENT_RE.sub(" ", css))
        parts, blocks = re.split(r"([{}])", css), []
        for text, mark in zip(parts[::2], [*parts[1::2], ""]):
            if mark == "{":
                blocks.append(text.rsplit(";", 1)[-1].strip())
                continue
            chosen = blocks.pop() if mark == "}" and blocks else ""
            if not chosen or chosen.startswith("@") or not _HIDDEN_STYLE_RE.search(text):
                continue
            for selector in chosen.split(","):
                last = _CSS_LAST_RE.split(selector.strip())[-1]
                if _CSS_PSEUDO_SEL_RE.search(last):
                    continue
                last = _CSS_STATE_RE.sub("", last)
                tag = m.group(0).lower() if (m := _CSS_TAG_RE.match(last)) else ""
                marks = frozenset(_CSS_MARK_RE.findall(last))
                if not marks and (tag in ("", "html", "body") or any(b.startswith("@") for b in blocks)):
                    continue  # the whole page, or how it is printed
                kept = self._rules.setdefault(min(marks) if marks else tag, [])
                if len(kept) < 200:
                    kept.append((tag, marks))

    def _hidden_by_rule(self, tag: str, attrs: dict[str, str]) -> bool:
        if not self._rules:
            return False
        mine = {"." + c for c in attrs.get("class", "").split()[:100]}
        if attrs.get("id"):
            mine.add("#" + attrs["id"].strip())
        mine.update(f"[{name}" for name in attrs)
        return any(want in ("", tag) and marks <= mine for key in (tag, *mine) for want, marks in self._rules.get(key, ()))

    def _inspect_css_block(self, css_text: str) -> None:
        for cm in _CSS_COMMENT_RE.finditer(css_text):
            inner = cm.group(0)[2:-2].strip()
            if inner:
                self.hidden.append(("css_comment", inner))
        cleaned = _CSS_COMMENT_RE.sub(" ", css_text)
        if "{" not in cleaned:
            return
        for rm in _CSS_RULE_RE.finditer(cleaned):
            selector = rm.group(1).strip()
            body = rm.group(2).strip()
            if not selector or not body:
                continue
            if _CSS_PSEUDO_SEL_RE.search(selector):
                for dm in _CSS_CONTENT_DECL_RE.finditer(body):
                    expr = dm.group(1)
                    parts = [
                        (m.group(1) if m.group(1) is not None else (m.group(2) or ""))
                        for m in _CSS_QUOTED_STR_RE.finditer(expr)
                    ]
                    if parts:
                        combined = "".join(parts)
                        combined = (
                            combined.replace('\\"', '"')
                            .replace("\\'", "'")
                            .replace("\\n", "\n")
                            .replace("\\a ", "\n")
                            .replace("\\A ", "\n")
                            .strip()
                        )
                        if combined:
                            self.hidden.append(("css_pseudo_content", combined))
            if _CSS_ATTR_EXFIL_SEL_RE.search(selector) and _CSS_REMOTE_URL_RE.search(body):
                snippet = re.sub(r"\s+", " ", f"{selector} {{ {body} }}").strip()[:160]
                self.direct_findings.append(Finding("css_attribute_exfil", "high", "css_style", snippet, 1))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "script":
            if "ld+json" in attr_map.get("type", "").lower():
                self._in_json_ld = True
            else:
                self._in_script = True
            return
        if t == "style":
            self._in_style = True
            self._style_chunks = []
            return
        if t == "svg":
            self._in_svg += 1
        elif t == "foreignobject":
            self._in_foreign_object += 1
        elif self._in_svg > 0 and t in self.SVG_META_TAGS:
            self._in_svg_meta += 1

        opacity_val = attr_map.get("opacity", "").strip()
        fill_op_val = attr_map.get("fill-opacity", "").strip()
        stroke_op_val = attr_map.get("stroke-opacity", "").strip()
        font_sz_val = attr_map.get("font-size", "").strip()
        vis_val = attr_map.get("visibility", "").strip().lower()
        disp_val = attr_map.get("display", "").strip().lower()
        w_val = attr_map.get("width", "").strip()
        h_val = attr_map.get("height", "").strip()

        is_xml_pres_hidden = (
            (bool(opacity_val) and bool(_ZERO_DIM_RE.match(opacity_val)))
            or (bool(fill_op_val) and bool(_ZERO_DIM_RE.match(fill_op_val)))
            or (bool(stroke_op_val) and bool(_ZERO_DIM_RE.match(stroke_op_val)))
            or (bool(font_sz_val) and bool(_TINY_FONT_ATTR_RE.match(font_sz_val)))
            or vis_val in ("hidden", "collapse")
            or disp_val == "none"
            or (
                t in ("foreignobject", "svg", "g")
                and bool(w_val)
                and bool(h_val)
                and bool(_ZERO_DIM_RE.match(w_val))
                and bool(_ZERO_DIM_RE.match(h_val))
            )
        )

        is_hidden = (
            "hidden" in attr_map
            or t in self.NOT_SHOWN_TAGS
            or attr_map.get("aria-hidden", "").lower() == "true"
            or bool(_HIDDEN_STYLE_RE.search(attr_map.get("style", "")))
            or (t == "input" and attr_map.get("type", "").lower() == "hidden")
            or is_xml_pres_hidden
        )
        if self._hidden and t in self.ENDED_BY.get(self._hidden[0][0], ()) and not any(name in self.LISTS for name, _sure in self._hidden[1:]):
            self._hidden.clear()
        if t not in self.VOID_TAGS:
            if is_hidden or self._hidden or self._hidden_by_rule(t, attr_map):
                self._hidden.append((t, is_hidden or (bool(self._hidden) and self._hidden[-1][1])))
            else:
                self._open[t] = self._open.get(t, 0) + 1

        # Inspect <iframe srcdoc="..."> embedded HTML documents
        if t == "iframe":
            srcdoc_val = attr_map.get("srcdoc", "").strip()
            if srcdoc_val:
                stripped_sd = re.sub(r"<[^>]+>", " ", html.unescape(srcdoc_val))
                stripped_sd = re.sub(r"\s+", " ", stripped_sd).strip()
                if stripped_sd:
                    self.hidden.append(("iframe_srcdoc", stripped_sd))

        # Inspect attributes commonly abused to smuggle prompts to browser agents
        for attr_name in ("alt", "title", "aria-label", "aria-description", "placeholder", "content", "value"):
            val = attr_map.get(attr_name, "").strip()
            if val and len(val) >= 12:
                if attr_name == "content" and t != "meta":
                    continue
                if attr_name == "value" and not is_hidden and t not in ("option", "param", "data"):
                    continue
                self.hidden.append((f"html_attr_{attr_name}", val))
        for attr_name, val in attr_map.items():
            if attr_name.startswith("data-") and len(val) >= 12 and " " in val.strip():
                self.hidden.append(("html_attr_data", val.strip()))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script":
            self._in_json_ld = False
            self._in_script = False
            return
        if t == "style":
            if self._in_style:
                self._inspect_css_block("".join(self._style_chunks))
            self._in_style = False
            self._style_chunks = []
            return
        if t in self.VOID_TAGS:
            return
        if t == "svg" and self._in_svg > 0:
            self._in_svg -= 1
        elif t == "foreignobject" and self._in_foreign_object > 0:
            self._in_foreign_object -= 1
        elif self._in_svg_meta > 0 and t in self.SVG_META_TAGS:
            self._in_svg_meta -= 1
        for i in range(len(self._hidden) - 1, max(-1, len(self._hidden) - 200), -1):
            if self._hidden[i][0] == t:
                del self._hidden[i:]
                return
        if self._open.get(t, 0) > 0:
            self._open[t] -= 1
            if self._hidden and self._hidden[0][0] in self.ENDED_BY:
                self._hidden.clear()  # its parent ended, and so did it

    def close(self) -> None:
        if self._in_style and self._style_chunks:
            self._inspect_css_block("".join(self._style_chunks))
            self._in_style = False
            self._style_chunks = []
        super().close()

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self._style_chunks.append(data)
            return
        if self._in_json_ld:
            text = data.strip()
            if text:
                self.hidden.append(("html_json_ld", text))
            return
        if self._in_script:
            # Inspect inline <script> only for HTML smuggling primitives (Blob + atob / createObjectURL)
            if "createObjectURL" in data or "msSaveOrOpenBlob" in data or ("Blob" in data and ("atob" in data or "Uint8Array" in data)):
                self.hidden.append(("html_script_smuggling", data.strip()[:4000]))
            if data.strip():
                self.hidden.append(("html_script", data.strip()))
            return
        text = data.strip()
        if not text:
            return
        if self._in_svg_meta > 0:
            self.hidden.append(("svg_metadata", text))
        elif self._in_foreign_object > 0:
            self.hidden.append(("svg_foreign_object", text))
        elif self._hidden:
            self.hidden.append(("hidden_css", text))
            if not self._hidden[-1][1]:
                self.visible.append(text)  # hidden by a rule that another rule may undo: nothing is lost for the reader
        else:
            self.visible.append(text)

    def unknown_decl(self, data: str) -> None:
        if data.strip():
            self.hidden.append(("html_cdata", data.strip()))

    def handle_comment(self, data: str) -> None:
        cleaned = data.strip()
        if cleaned:
            self.hidden.append(("html_comment", cleaned))
