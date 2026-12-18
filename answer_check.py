"""Проверка ответа ИИ по тексту найденных источников.

Модуль не зависит от FastAPI и сети, поэтому его можно проверять отдельными тестами.
Проверяет то, что чаще всего выдумывает языковая модель:
  - суммы штрафов ($);
  - сроки (минуты, часы, сутки, дни, месяцы, годы);
  - цитаты в кавычках «…»;
  - привязку «статья N — к такому-то кодексу» (ст. 12.8 УК должна быть именно в УК);
  - части статьи («ч. 2 ст. 12.8»: такая часть должна быть в найденном тексте);
  - пометку «это вывод из норм»: ответ из нескольких статей должен сам назвать себя выводом;
Номера статей без указания кодекса проверяет прежняя функция в app.py, сюда её результат передаётся.
Принцип: ничего не удаляем из ответа и не «исправляем» сами, а честно помечаем, что не нашли в тексте.
"""
from __future__ import annotations

import re
from typing import Any

# ---------------------------------------------------------------- нормализация

_THOUSANDS_SPACE_RE = re.compile(r"(?<=\d)[   ](?=\d{3}(?!\d))")
_PUNCT_RE = re.compile(r"[^\w\s]", re.UNICODE)


def _norm(text: Any) -> str:
    value = str(text or "").lower().replace("ё", "е").replace(" ", " ")
    value = _THOUSANDS_SPACE_RE.sub("", value)  # «5 000» -> «5000»
    return re.sub(r"\s+", " ", value).strip()


def _plain(text: Any) -> str:
    """Для сравнения цитат: без знаков препинания и лишних пробелов."""
    return re.sub(r"\s+", " ", _PUNCT_RE.sub(" ", _norm(text))).strip()


def _canon_number(raw: str) -> str:
    """'5 000' -> '5000', '5.000' -> '5000', '5,5' -> '5.5'."""
    s = re.sub(r"\s+", "", raw)
    if re.fullmatch(r"\d{1,3}(?:[.,]\d{3})+", s):
        return re.sub(r"[.,]", "", s)
    return s.replace(",", ".")


def _source_numbers(texts: list[str]) -> set[str]:
    numbers: set[str] = set()
    for text in texts:
        for match in re.findall(r"\d+(?:[.,]\d+)*", _norm(text)):
            numbers.add(_canon_number(match))
            numbers.add(match.replace(",", "."))
    return numbers


# слова для небольших чисел: в законе срок может быть написан словами
_NUMBER_WORDS: dict[str, tuple[str, ...]] = {
    "1": ("один", "одн", "одна", "одни"), "2": ("два", "две", "двух"), "3": ("три", "трех", "трём"),
    "4": ("четыре", "четырех"), "5": ("пять", "пяти"), "6": ("шесть", "шести"), "7": ("семь", "семи"),
    "8": ("восемь", "восьми"), "9": ("девять", "девяти"), "10": ("десять", "десяти"),
    "12": ("двенадцать", "двенадцати"), "15": ("пятнадцать", "пятнадцати"), "20": ("двадцать", "двадцати"),
    "24": ("двадцать четыре", "двадцати четырех"), "30": ("тридцать", "тридцати"),
    "48": ("сорок восемь", "сорока восьми"), "72": ("семьдесят два", "семидесяти двух"),
}


def _number_in_sources(number: str, numbers: set[str], plain_text: str) -> bool:
    if number in numbers:
        return True
    for word in _NUMBER_WORDS.get(number, ()):
        if re.search(r"(?<!\w)" + re.escape(word) + r"(?!\w)", plain_text):
            return True
    return False


# ---------------------------------------------------------------- извлечение из ответа

_AMOUNT = r"(\d{1,3}(?:[ \u00a0\u202f.,]\d{3})+|\d+(?:[.,]\d{1,2})?)"
_MONEY_RE = re.compile(
    rf"(?:\$\s*{_AMOUNT}(?!\d)|{_AMOUNT}(?!\d)\s*(?:\$|долл\w*|usd))", re.IGNORECASE
)
_DURATION_RE = re.compile(
    r"(?<![\d.,])(\d{1,3})\s*(?:минут\w*|мин\b|час(?:а|ов|у)?\b|сут(?:ок|ки|ка|кам|ками|ках)?\b"
    r"|дн(?:я|ей|ь|и|ям|ями|ях)\b|день\b|недел(?:и|ю|ь|ям)?\b|месяц(?:а|ев|ам)?\b|лет\b|год(?:а|у|ов)?\b)",
    re.IGNORECASE,
)
_QUOTE_RE = re.compile(r"«([^»]{20,400})»|“([^”]{20,400})”|\"([^\"]{20,400})\"")
_ARTICLE_REF_RE = re.compile(r"(?i)(?:\bст\.?|статья|статьи|статье|статью)\s*(\d{1,3}(?:\.\d{1,3}){0,2})")

# Сокращение кодекса -> слово в его названии (в нормализованном виде).
CODE_WORDS: dict[str, str] = {
    "ук": "уголовн", "коап": "административн", "пк": "процессуальн",
    "дк": "дорожн", "тк": "трудов", "эк": "этическ",
}
_CODES = "|".join(sorted(CODE_WORDS, key=len, reverse=True))
_REF_CODE_BEFORE_RE = re.compile(
    rf"(?i)\b({_CODES})\b\s*,?\s*(?:ст\.?|статья|статьи|статье|статью)\s*(\d{{1,3}}(?:\.\d{{1,3}}){{0,2}})"
)
_REF_CODE_AFTER_RE = re.compile(
    rf"(?i)(?:ст\.?|статья|статьи|статье|статью)\s*(\d{{1,3}}(?:\.\d{{1,3}}){{0,2}})"
    rf"(?:\s*ч(?:асть|\.)?\s*\d+)?(?:\s*п(?:ункт|\.)?\s*[\w«»\"]+)?\s*,?\s*\b({_CODES})\b"
)


def _money_in(answer: str) -> list[str]:
    found: list[str] = []
    for m in _MONEY_RE.finditer(answer or ""):
        value = _canon_number(m.group(1) or m.group(2) or "")
        if value and value not in found:
            found.append(value)
    return found


def _durations_in(answer: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for m in _DURATION_RE.finditer(answer or ""):
        item = (m.group(1), m.group(0).strip())
        if item[0] not in [x[0] for x in found]:
            found.append(item)
    return found


def _quotes_in(answer: str) -> list[str]:
    found: list[str] = []
    for m in _QUOTE_RE.finditer(answer or ""):
        text = next((g for g in m.groups() if g), "").strip()
        if text and text not in found:
            found.append(text)
    return found


def _quote_supported(quote: str, plain_sources: str, source_words: set[str]) -> bool:
    plain = _plain(quote)
    if plain and plain in plain_sources:
        return True
    words = [w for w in plain.split() if len(w) >= 4]
    if len(words) < 4:
        return True  # слишком короткая «цитата»: по ней нельзя судить
    hit = sum(1 for w in words if w in source_words)
    return hit / len(words) >= 0.85  # близкий пересказ внутри кавычек не считаем выдумкой


def _refs_with_code(answer: str) -> list[tuple[str, str]]:
    refs: list[tuple[str, str]] = []
    for m in _REF_CODE_BEFORE_RE.finditer(answer or ""):
        refs.append((m.group(1).lower(), m.group(2)))
    for m in _REF_CODE_AFTER_RE.finditer(answer or ""):
        refs.append((m.group(2).lower(), m.group(1)))
    unique: list[tuple[str, str]] = []
    for ref in refs:
        if ref not in unique:
            unique.append(ref)
    return unique


def _source_haystack(source: dict[str, Any]) -> str:
    return _norm(" ".join(
        str(source.get(k) or "") for k in ("article", "heading", "title", "text")
    ))


_PART_AFTER_RE = re.compile(
    r"(?i)(?:\bст\.?|статья|статьи|статье|статью)\s*(\d{1,3}(?:\.\d{1,3}){0,2})"
    r"(?:(?!\bст\.?\s*\d|статья|статьи)[^\n;]){0,60}?\bч(?:асть|асти|\.)?\s*(\d{1,2})\b"
)
_PART_BEFORE_RE = re.compile(
    r"(?i)\bч(?:асть|асти|\.)?\s*(\d{1,2})\b[^\n;]{0,12}?(?:\bст\.?|статьи|статья)\s*(\d{1,3}(?:\.\d{1,3}){0,2})"
)


def _parts_in(answer: str) -> list[tuple[str, str]]:
    """Пары (номер статьи, номер части): «ст. 12.8, ч. 2» и «ч. 2 ст. 12.8»."""
    found: list[tuple[str, str]] = []
    for m in _PART_AFTER_RE.finditer(answer or ""):
        found.append((m.group(1), m.group(2)))
    for m in _PART_BEFORE_RE.finditer(answer or ""):
        found.append((m.group(2), m.group(1)))
    unique: list[tuple[str, str]] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique


def _article_parts(text: str) -> set[str]:
    """Какие части есть в тексте статьи: строки «ч. 2 …» или «часть 2»."""
    parts = set(re.findall(r"(?im)^\s*ч(?:асть|\.)?\s*(\d{1,2})\b", text or ""))
    parts |= set(re.findall(r"(?i)\bчасть\s+(\d{1,2})\b", text or ""))
    return parts


def _has_article(haystack: str, number: str) -> bool:
    pattern = r"(?<!\d)(?<!\d\.)" + re.escape(number) + r"(?!\d)(?!\.\d)"
    return re.search(pattern, haystack) is not None


# Фразы, которыми ответ честно говорит: «это вывод из норм, а не прямая цитата».
# Заголовок «Вывод:» из формата ответа сюда не входит: он есть у любого ответа на вопрос о полномочиях.
_INFERENCE_MARK_RE = re.compile(
    r"(?i)(это вывод|вывод из норм|вывод по норм|вывод \(по логике|по логике норм|прямой статьи нет|вывод \(в базе нет|вывод сделан|не прямая (?:цитата|норма)|"
    r"прямого указания[^.]{0,40}нет|прямо не указано|прямо не сказано|по норме о более общем|"
    r"нет прямого указания|нет прямой нормы)"
)


def _inference_state(answer: str, sources: list[dict[str, Any]], reasoning: bool, deterministic: bool) -> str | None:
    """'marked' — ответ сам называет себя выводом; 'unmarked' — ответ собран из нескольких статей, а пометки нет;
    None — обычный ответ по одной норме."""
    if deterministic:
        return None
    if _INFERENCE_MARK_RE.search(answer or ""):
        return "marked"
    if reasoning:
        cited = {n for n in _ARTICLE_REF_RE.findall(answer or "")}
        if len(cited) >= 2:
            return "unmarked"
    return None


# ---------------------------------------------------------------- главная функция

def verify_answer(
    answer: str,
    sources: list[dict[str, Any]],
    question: str = "",
    deterministic: bool = False,
    article_issues: list[str] | None = None,
    reasoning: bool = False,
    advice: bool = False,
) -> dict[str, Any]:
    """Возвращает {status, label, issues, checked}.

    status: 'source' — текст взят из базы без пересказа ИИ; 'ok' — всё проверяемое найдено в источниках;
            'warn' — есть непод­твержд­ённое; 'none' — в ответе нечего сверять.
    """
    if deterministic:
        return {"status": "source", "label": "Текст статьи из базы, без пересказа ИИ", "issues": [],
                "checked": {}, "inference": None}

    sources = [s for s in (sources or []) if isinstance(s, dict)]
    texts = [str(s.get("text") or "") + " " + str(s.get("heading") or s.get("title") or "") for s in sources]
    numbers = _source_numbers(texts)
    plain_text = _plain(" ".join(texts))
    source_words = set(plain_text.split())
    question_numbers = _source_numbers([question])

    issues: list[dict[str, str]] = []
    checked = {"articles": 0, "amounts": 0, "terms": 0, "quotes": 0, "bindings": 0, "parts": 0}

    # 1. Номера статей (результат прежней проверки передаёт app.py)
    article_numbers = list(dict.fromkeys(_ARTICLE_REF_RE.findall(answer or "")))
    checked["articles"] = len(article_numbers)
    for number in article_issues or []:
        issues.append({"type": "article", "value": number, "text": f"ст. {number}"})

    # 2. Суммы
    for value in _money_in(answer):
        if value in question_numbers:
            continue
        checked["amounts"] += 1
        if value not in numbers:
            issues.append({"type": "amount", "value": value, "text": f"сумма {value}$"})

    # 3. Сроки
    for number, phrase in _durations_in(answer):
        if number in question_numbers:
            continue
        checked["terms"] += 1
        if not _number_in_sources(number, numbers, plain_text):
            issues.append({"type": "term", "value": number, "text": f"срок «{phrase}»"})

    # 4. Цитаты
    for quote in _quotes_in(answer):
        checked["quotes"] += 1
        if not _quote_supported(quote, plain_text, source_words):
            short = quote if len(quote) <= 60 else quote[:57] + "…"
            issues.append({"type": "quote", "value": quote[:80], "text": f"цитата «{short}»"})

    # 5. «Статья N такого-то кодекса» должна быть в этом кодексе
    for code, number in _refs_with_code(answer):
        keyword = CODE_WORDS.get(code)
        if not keyword:
            continue
        checked["bindings"] += 1
        in_code = [s for s in sources if keyword in _norm(s.get("document") or s.get("title") or "")]
        if not any(_has_article(_source_haystack(s), number) for s in in_code):
            issues.append({"type": "binding", "value": f"{code}:{number}",
                           "text": f"ст. {number} не найдена в {code.upper() if code != 'коап' else 'КоАП'} среди источников"})

    # 6. «ч. N ст. X»: такая часть должна быть в найденном тексте этой статьи
    for number, part in _parts_in(answer):
        owners = [s for s in sources if str(s.get("article") or "").strip() == number and not s.get("mention_only")]
        if not owners:
            continue  # самой статьи среди источников нет: это уже ловит проверка номеров
        checked["parts"] += 1
        known: set[str] = set()
        for owner in owners:
            known |= _article_parts(str(owner.get("text") or ""))
        if part in known:
            continue
        if not known and part == "1":
            continue  # в статье части не нумерованы: «ч. 1» означает всю статью
        have = ", ".join(sorted(known, key=int)) if known else "нет нумерации частей"
        issues.append({"type": "part", "value": f"{number}:{part}",
                       "text": f"ч. {part} ст. {number} (в тексте статьи: {have})"})

    inference = _inference_state(answer, sources, reasoning, deterministic=False)

    if issues:
        status = "warn"
        label = "Не подтверждено текстом источников: " + "; ".join(i["text"] for i in issues[:5])
    elif sum(checked.values()) > 0:
        status = "ok"
        parts = []
        if checked["articles"]:
            parts.append(f"статьи: {checked['articles']}")
        if checked["amounts"]:
            parts.append(f"суммы: {checked['amounts']}")
        if checked["terms"]:
            parts.append(f"сроки: {checked['terms']}")
        if checked["quotes"]:
            parts.append(f"цитаты: {checked['quotes']}")
        if checked["parts"]:
            parts.append(f"части: {checked['parts']}")
        label = "Сверено с текстом источников (" + ", ".join(parts) + ")"
    else:
        status = "none"
        label = ""
    return {"status": status, "label": label, "issues": issues, "checked": checked, "inference": inference}


def warning_text(result: dict[str, Any] | None) -> str:
    """Строка-предупреждение для текста ответа. Ошибки по номерам статей app.py добавляет сам."""
    if not result:
        return ""
    lines: list[str] = []
    if result.get("status") == "warn":
        extra = [i["text"] for i in result.get("issues", []) if i.get("type") != "article"]
        if extra:
            lines.append("⚠ Не найдено в тексте источников: " + "; ".join(extra[:5]) + ". Проверьте эти данные по закону.")
    if result.get("inference") == "unmarked":
        lines.append("ℹ Ответ собран из нескольких норм, это вывод, а не прямая цитата одной статьи. Сверьтесь с источниками ниже.")
    return "\n".join(lines)
