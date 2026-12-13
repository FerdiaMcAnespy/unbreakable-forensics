"""Chromium History and Shortcuts rows on synthetic images.

The tables are made with sqlite3 from Chromium's own CREATE TABLE statements
(components/history/core/browser/url_database.cc and visit_database.cc,
components/omnibox/browser/shortcuts_database.cc, main branch). Synthetic only.
"""

import datetime as dt
import random
import sqlite3

from unbreakableforensics.appdb import CSV_FIELDS, KINDS, LABEL_FOR_KIND, find_appdb, transition_words
from unbreakableforensics.lime import MemoryImage, write_lime

BASE = 0x30000000
EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)


def webkit(text):
    when = dt.datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return int((when - EPOCH).total_seconds()) * 1_000_000 + 780_000


URLS = ("CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,"
        "visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,"
        "last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL)")
TERMS = ("CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,"
         "term LONGVARCHAR NOT NULL,normalized_term LONGVARCHAR NOT NULL)")
VISITS = ("CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,"
          "from_visit INTEGER,external_referrer_url TEXT,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,"
          "visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,"
          "opener_visit INTEGER,originator_cache_guid TEXT,originator_visit_id INTEGER,originator_from_visit INTEGER,"
          "originator_opener_visit INTEGER,is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL,"
          "consider_for_ntp_most_visited BOOLEAN DEFAULT FALSE NOT NULL,visited_link_id INTEGER DEFAULT 0 NOT NULL,"
          "app_id TEXT)")
SHORTCUTS = ("CREATE TABLE omni_box_shortcuts(id VARCHAR PRIMARY KEY,text VARCHAR,fill_into_edit VARCHAR,url VARCHAR,"
             "document_type INTEGER,contents VARCHAR,contents_class VARCHAR,description VARCHAR,"
             "description_class VARCHAR,transition INTEGER,type INTEGER,keyword VARCHAR,last_access_time INTEGER,"
             "number_of_hits INTEGER)")
SEARCH_URL = "https://www.google.com/search?q=sentence+for+speeding&sourceid=chrome-mobile"


def history(path, terms=(("sentence for speeding", "sentence for speeding"),), url_for_term=SEARCH_URL):
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    for statement in (URLS, TERMS, VISITS, SHORTCUTS):
        conn.execute(statement)
    conn.execute("INSERT INTO urls VALUES (1, 'https://www.bbc.co.uk/weather', 'BBC Weather', 1, 0, ?, 0)",
                 (webkit("2026-12-12 16:33:05"),))
    conn.execute("INSERT INTO urls VALUES (2, ?, 'sentence for speeding - Google Search', 2, 0, ?, 0)",
                 (url_for_term, webkit("2026-12-12 16:53:19")))
    for term, normal in terms:
        conn.execute("INSERT INTO keyword_search_terms VALUES (2, 2, ?, ?)", (term, normal))
    typed = 0x01 | 0x02000000 | 0x10000000 | 0x20000000
    conn.execute("INSERT INTO visits VALUES (7, 1, ?, 0, '', ?, 3, 1500000, 1, 0, '', 0, 0, 0, 0, 1, 0, NULL)",
                 (webkit("2026-12-12 16:33:05"), typed))
    conn.execute("INSERT INTO omni_box_shortcuts VALUES ('0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0', 'sentence for',"
                 " 'sentence for speeding', ?, 0, 'sentence for speeding', '0,0', 'Google Search', '0,4', 5, 7,"
                 " 'google.com', ?, 1)", (SEARCH_URL, webkit("2026-12-12 16:53:19")))
    conn.commit()
    conn.close()
    return path.read_bytes()


def image(tmp_path, blob):
    data = bytearray(random.Random(5).randbytes(0x40000))
    data[0x1000 : 0x1000 + len(blob)] = blob
    path = tmp_path / "chrome.lime"
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


def found(tmp_path, **kwargs):
    return list(find_appdb(image(tmp_path, history(tmp_path / "History", **kwargs))))


def by_kind(rows, kind):
    return [row for row in rows if row.kind == kind]


def test_the_new_kinds_have_labels_and_the_csv_has_a_url_column():
    for kind in ("chrome-url-row", "chrome-visit", "chrome-search-term", "omnibox-shortcut"):
        assert kind in KINDS and LABEL_FOR_KIND[kind]
    assert CSV_FIELDS[-1] == "url"


def test_urls_rows_are_named_with_their_counts_and_last_visit_time(tmp_path):
    rows = by_kind(found(tmp_path), "chrome-url-row")
    assert [(r.rowid, r.url, r.body, r.date_utc) for r in rows] == [
        ("1", "https://www.bbc.co.uk/weather", "BBC Weather", "2026-12-12 16:33:05 UTC"),
        ("2", SEARCH_URL, "sentence for speeding - Google Search", "2026-12-12 16:53:19 UTC")]
    assert "visits 2, typed 0" in rows[1].value


def test_a_urls_row_is_not_also_reported_as_a_plain_table_row(tmp_path):
    rows = found(tmp_path)
    assert not [r for r in by_kind(rows, "table-row") if "bbc.co.uk" in r.value]


def test_a_search_term_is_joined_to_its_url_row_for_its_time(tmp_path):
    rows = by_kind(found(tmp_path), "chrome-search-term")
    assert len(rows) == 1
    assert rows[0].body == "sentence for speeding"
    assert rows[0].url == SEARCH_URL
    assert rows[0].date_utc == "2026-12-12 16:53:19 UTC"


def test_a_search_term_is_not_joined_to_a_url_row_that_does_not_hold_the_term(tmp_path):
    rows = by_kind(found(tmp_path, url_for_term="https://www.google.com/search?q=other+words"), "chrome-search-term")
    assert len(rows) == 1
    assert rows[0].date_utc == "" and rows[0].url == ""
    assert "no URL row" in rows[0].value


def test_a_search_term_whose_lower_case_column_differs_is_not_a_search_term(tmp_path):
    rows = found(tmp_path, terms=(("sentence for speeding", "something else"),))
    assert by_kind(rows, "chrome-search-term") == []


def test_a_visit_row_has_its_time_transition_in_words_and_its_url(tmp_path):
    rows = by_kind(found(tmp_path), "chrome-visit")
    assert len(rows) == 1
    assert rows[0].date_utc == "2026-12-12 16:33:05 UTC"
    assert rows[0].direction == "typed; from the address bar; chain start; chain end"
    assert rows[0].url == "https://www.bbc.co.uk/weather"


def test_transition_words_reject_unknown_bits():
    assert transition_words(8) == "reload"
    assert transition_words(-2147483648) == "link; server redirect"
    assert transition_words(11) is None
    assert transition_words(0x100) is None


def test_an_omnibox_shortcut_gives_the_typed_text_url_and_time(tmp_path):
    rows = by_kind(found(tmp_path), "omnibox-shortcut")
    assert len(rows) == 1
    assert rows[0].body == "sentence for"
    assert rows[0].url == SEARCH_URL
    assert rows[0].date_utc == "2026-12-12 16:53:19 UTC"


def test_a_seven_column_row_with_a_unix_millisecond_time_is_not_a_urls_row(tmp_path):
    conn = sqlite3.connect(tmp_path / "other.db")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, url TEXT, title TEXT, a INTEGER, b INTEGER, at INTEGER,"
                 " h INTEGER)")
    conn.execute("INSERT INTO t VALUES (1, 'https://example.org/', 'Example', 1, 0, 1765558399000, 0)")
    conn.commit()
    conn.close()
    rows = list(find_appdb(image(tmp_path, (tmp_path / "other.db").read_bytes())))
    assert by_kind(rows, "chrome-url-row") == []
    assert by_kind(rows, "table-row")
