# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The URL-liveness cache is the one thing this bundle writes, and it had four ways to lie.

All four were invisible in normal use, which is why they need tests rather than care.

1. `--corpus` threaded through every loader in advise.py and stopped at the cache. A run
   against another corpus read and WROTE the installed bundle's own cache, and the header
   printed a relpath of the module global, which rendered identically either way -- so the
   output positively suggested the flag had been honoured.

2. A transport failure wrote `unreachable` over whatever a URL's entry held and re-stamped
   `checked`, suppressing any re-check for the full staleness window. The shipped cache holds
   215 URLs all checked on one day, so the FIRST offline run after they go stale would have
   turned 208 known-live sources into 208 apparently dead ones for a fortnight, and every
   REFERENCES line would have carried '<<< unreachable' -- which reads as a claim about the
   source, not about the caller's network.

3. The transport-failure branch caught only Python's own timeout and OSError, and curl's exit
   status was never read. A curl that runs and fails -- no route, no resolver, a refused
   connection -- hands back an empty body with nothing raised, so an offline run filed live
   URLs as DEPRECATED-OR-EMPTY, cached that for the staleness window, and printed "0
   unreachable" over it (0.50.0). The tests at the end run advise.py itself, with a stub curl
   first on PATH, because the defect lived between the process and the function: a test that
   replaces subprocess.run with a fake that raises never saw it.

4. curl exits 0 on an HTTP error, and the status was never read either. A refusal became a
   verdict -- a 403 page carrying a title was filed `live` under the refusal's own title, one
   with none DEPRECATED-OR-EMPTY -- and a PDF answering 200, which has no <title>, was filed
   DEPRECATED-OR-EMPTY. 0.50.0 cites the corpus's first PDF primaries, and a second filing on
   sec.gov, whose 403 page is titled. curl now reports the status and content type after the
   body, a refusal writes nothing, and a 2xx answer served with a content type other than HTML
   is filed live.

The same stub records what each request carried, so they also hold the liveness check to an
honest client name with no contact address, where it sent a desktop browser's User-Agent.
"""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import advise as A  # noqa: E402

URL = "https://example.invalid/technique/T9999/"
ADVISE = os.path.join(ROOT, "scripts", "advise.py")
BUNDLE_CACHE = os.path.join(ROOT, "corpus", "reference", "url-liveness.json")
# A pattern whose answer prints record and ATT&CK URLs, the two kinds the check reaches.
PATTERN = "pat-edge-appliance-integrity-mismatch"


def _corpus(tmp_path, entry):
    ref = tmp_path / "reference"
    ref.mkdir(parents=True)
    (ref / "url-liveness.json").write_text(json.dumps({URL: entry}), encoding="utf-8")
    return str(tmp_path)


def _write_out(args, status, kind):
    """What curl prints after the body for the -w format it was given, as curl expands it."""
    if "-w" not in args:
        return b""
    fmt = args[args.index("-w") + 1]
    return (fmt.replace("\\n", "\n").replace("%{http_code}", str(status))
            .replace("%{content_type}", kind).encode("utf-8"))


def _answer(body, status=200, kind="text/html; charset=utf-8", code=0, seen=None):
    """A stand-in for subprocess.run answering as curl does: the body, then the write-out."""
    def run(args, **kwargs):
        if seen is not None:
            seen.append(list(args))
        return type("R", (), {"returncode": code,
                              "stdout": body + _write_out(args, status, kind)})()
    return run


def test_the_cache_follows_corpus_rather_than_the_installed_bundle(tmp_path, monkeypatch):
    """The whole point of --corpus. Write into a scratch corpus, leave the bundle alone."""
    fresh = datetime.date.today().isoformat()
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "old", "state": "live"})
    monkeypatch.setattr(A.subprocess, "run", _answer(b"<title>New Title</title>"))

    before = open(os.path.join(ROOT, "corpus", "reference", "url-liveness.json"),
                  encoding="utf-8").read()
    cache, todo, unreachable = A.liveness([URL], True, corpus)
    after = open(os.path.join(ROOT, "corpus", "reference", "url-liveness.json"),
                 encoding="utf-8").read()

    assert before == after, "a --corpus run wrote to the installed bundle's cache"
    written = json.loads((tmp_path / "reference" / "url-liveness.json").read_text(encoding="utf-8"))
    assert written[URL]["state"] == "live"
    assert written[URL]["checked"] == fresh


@pytest.mark.parametrize("boom", [OSError("no curl"), subprocess.TimeoutExpired("curl", 40)])
def test_a_transport_failure_never_overwrites_a_verdict(tmp_path, monkeypatch, boom):
    """No network is not evidence that a source is dead."""
    held = {"checked": "1970-01-01", "title": "Brute Force, Technique T1110", "state": "live"}
    corpus = _corpus(tmp_path, dict(held))

    def explode(*args, **kwargs):
        raise boom
    monkeypatch.setattr(A.subprocess, "run", explode)
    report = {}

    cache, todo, unreachable = A.liveness([URL], True, corpus, report)

    assert unreachable == 1, "the run did not report the URL as unreachable"
    # The reason decides URL_NOT_VERIFIED's closing sentence: a curl that hung past the
    # timeout was sent, so it is no curl that could not be started.
    timed_out = isinstance(boom, subprocess.TimeoutExpired)
    assert report["unreachable"] == [(URL, "curl timed out" if timed_out else A.NO_CURL)], report
    if timed_out:
        line = A.not_verified_text([URL], report)
        assert "curl could not be started" not in line, line
        assert "the caller's network is the likely cause" in line, line
    assert cache[URL] == held, "a transport failure overwrote a live verdict"
    on_disk = json.loads((tmp_path / "reference" / "url-liveness.json").read_text(encoding="utf-8"))
    assert on_disk[URL]["state"] == "live"
    assert on_disk[URL]["checked"] == "1970-01-01", \
        "`checked` was re-stamped, which suppresses the re-check for the staleness window"


@pytest.mark.parametrize("status, body", [
    pytest.param(200, b"", id="empty-200"),
    pytest.param(200, b"<html><body>gone</body></html>", id="untitled-200"),
    pytest.param(404, b"", id="empty-404"),
])
def test_an_empty_page_is_still_recorded_as_deprecated(tmp_path, monkeypatch, status, body):
    """The fix must not cost the signal the cache was built for.

    A URL that was live and is now empty is a deprecated technique -- that is how the whole
    T1562 family was caught -- so 'reachable but empty' must stay distinguishable from
    'could not reach it'. This read the script for the string until 0.50.0, which its own
    docstring also carried, so it held nothing; it now runs the function.
    """
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "Old", "state": "live"})
    monkeypatch.setattr(A.subprocess, "run", _answer(body, status=status))

    cache, todo, unreachable = A.liveness([URL], True, corpus)

    assert unreachable == 0
    assert cache[URL] == {"checked": datetime.date.today().isoformat(), "title": "",
                          "state": "DEPRECATED-OR-EMPTY"}


@pytest.mark.parametrize("markup", [
    b'<title data-react-helmet="true">Uncloaking VoidProxy</title>',
    b"<title lang='en'>Uncloaking VoidProxy</title>",
    b'<title\n  data-rh="true">Uncloaking VoidProxy</title>',
])
def test_a_title_carrying_attributes_is_not_read_as_an_empty_page(tmp_path, monkeypatch, markup):
    """A third way the check could lie, and the one that outlived the other two.

    The cache was carrying seven non-live verdicts on pages that answer 200 with 160 KB or
    more, and the recorded diagnosis was that those publishers render the title in
    JavaScript. For Okta that is not what happens: the title is in the served markup and
    carries an attribute, so a pattern requiring a bare open tag misses it and files a live
    page as DEPRECATED-OR-EMPTY. Five of the seven cleared on their own when their
    publishers changed markup, which would have left this failing quietly on two.
    """
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "", "state": "live"})
    monkeypatch.setattr(A.subprocess, "run", _answer(markup))

    cache, todo, unreachable = A.liveness([URL], True, corpus)

    assert cache[URL]["title"] == "Uncloaking VoidProxy"
    assert cache[URL]["state"] == "live", \
        "a title carrying an attribute was read as an empty page"


def test_an_element_whose_name_merely_starts_with_title_is_not_a_title(tmp_path, monkeypatch):
    """The fix must widen the tag, not the name. <titlebar> is not <title>."""
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "", "state": "live"})
    monkeypatch.setattr(A.subprocess, "run", _answer(b"<titlebar>chrome</titlebar>"))

    cache, todo, unreachable = A.liveness([URL], True, corpus)

    assert cache[URL]["state"] == "DEPRECATED-OR-EMPTY"


# What curl writes for each failure, measured with curl itself: 000 where no answer came, and
# the status it had read where a timeout cut the body short after the headers.
@pytest.mark.parametrize("code, status, body", [
    pytest.param(6, "000", b"", id="could-not-resolve-host"),
    pytest.param(7, "000", b"", id="could-not-connect"),
    pytest.param(28, 200, b"<html><head><title>Half a page</title>",
                 id="timed-out-after-the-title"),
])
def test_a_curl_that_fails_files_no_verdict(tmp_path, monkeypatch, code, status, body):
    """curl ran and failed. Its exit status, not the body, says whether anything was read.

    A body cut short by a timeout can carry a title and a status, and is still not a verdict:
    the fetch did not finish, so neither 'live' nor DEPRECATED-OR-EMPTY is something it found
    out. The stand-in writes what curl writes, so for the timeout the exit status is all that
    stands between a 200 with a title and a verdict.
    """
    held = {"checked": "1970-01-01", "title": "Brute Force, Technique T1110", "state": "live"}
    corpus = _corpus(tmp_path, dict(held))
    disk = tmp_path / "reference" / "url-liveness.json"
    before = disk.read_bytes()
    unseen = "https://example.invalid/never-checked/"
    monkeypatch.setattr(A.subprocess, "run", _answer(body, status=status, code=code))
    report = {}

    cache, todo, unreachable = A.liveness([URL, unseen], True, corpus, report)

    assert unreachable == 2, "a failed curl was not counted as unreachable"
    why = "curl exit {}".format(code)
    assert report["unreachable"] == [(URL, why), (unseen, why)], report
    assert report["answered"] == 0 and report["refused"] == []
    assert cache[URL] == held, "a failed curl overwrote a verdict"
    assert unseen not in cache, "a failed curl was cached as a verdict"
    assert disk.read_bytes() == before, "a failed curl rewrote the cache on disk"


@pytest.mark.parametrize("kind", ["application/pdf", "application/octet-stream",
                                  "application/pdf; qs=0.001"])
def test_a_document_that_is_not_a_web_page_is_live_with_no_title(tmp_path, monkeypatch, kind):
    """A PDF has no <title> to find, and its XMP block's <dc:title> is not one. The title test
    filed a PDF answering 200 as DEPRECATED-OR-EMPTY, the same false 'dead source' claim the
    transport fix exists to remove, and 0.50.0 cites PDFs as primary sources."""
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "", "state": "live"})
    pdf = (b"%PDF-1.7\n1 0 obj<</Type/Metadata>>stream\n<x:xmpmeta><dc:title><rdf:Alt><rdf:li>"
           b"Media statement</rdf:li></rdf:Alt></dc:title></x:xmpmeta>\nendstream\n%%EOF\n")
    monkeypatch.setattr(A.subprocess, "run", _answer(pdf, kind=kind))

    cache, todo, unreachable = A.liveness([URL], True, corpus)

    assert unreachable == 0
    assert cache[URL] == {"checked": datetime.date.today().isoformat(), "title": "",
                          "state": "live", "content_type": kind.split(";")[0]}


def test_an_empty_document_is_still_empty(tmp_path, monkeypatch):
    """Only a document with a body is live: an empty 200 is empty whatever its type says."""
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "", "state": "live"})
    monkeypatch.setattr(A.subprocess, "run", _answer(b"", kind="application/pdf"))

    cache, _, _ = A.liveness([URL], True, corpus)

    assert cache[URL]["state"] == "DEPRECATED-OR-EMPTY"


REFUSAL = (b"<html><head><title>SEC.gov | Your Request Originates from an Undeclared Automated "
           b"Tool</title></head><body>Access Denied</body></html>")
# The refusals the README, the CHANGELOG and references/answering-another-session.md list,
# written out here rather than read from advise.py: parametrised over the constant, a status
# dropped from it took its own cases with it, and nothing failed.
REFUSED = (401, 403, 407, 429, 451, 503)


def test_the_refused_statuses_are_the_ones_the_documents_list():
    assert A.REFUSED_STATUSES == REFUSED
    listed = "401, 403, 407, 429, 451 or 503"
    for doc in ("README.md", "CHANGELOG.md",
                os.path.join("references", "answering-another-session.md")):
        with open(os.path.join(ROOT, doc), encoding="utf-8") as h:
            assert listed in " ".join(h.read().split()), doc


@pytest.mark.parametrize("status", REFUSED)
@pytest.mark.parametrize("body", [pytest.param(REFUSAL, id="titled"),
                                  pytest.param(b"<html><body>Forbidden</body></html>",
                                               id="untitled")])
def test_a_site_that_refuses_the_request_files_no_verdict(tmp_path, monkeypatch, status, body):
    """curl exits 0 on a 403, so the refusal page was read as the page: titled, it was filed
    `live` under the refusal's title; untitled, DEPRECATED-OR-EMPTY. The titled body is the
    answer a cited sec.gov filing gave a plain curl on 2026-11-28. A refusal says nothing
    about the page, so it is counted, named, and writes nothing."""
    held = {"checked": "1970-01-01", "title": "Brute Force, Technique T1110", "state": "live"}
    corpus = _corpus(tmp_path, dict(held))
    disk = tmp_path / "reference" / "url-liveness.json"
    before = disk.read_bytes()
    unseen = "https://example.invalid/never-checked/"
    monkeypatch.setattr(A.subprocess, "run", _answer(body, status=status))
    report = {}

    cache, todo, unreachable = A.liveness([URL, unseen], True, corpus, report)

    assert unreachable == 0, "a refusal is not a network failure"
    assert report["refused"] == [(URL, "HTTP {}".format(status)),
                                 (unseen, "HTTP {}".format(status))]
    assert report["answered"] == 2
    assert cache[URL] == held, "a refusal overwrote a verdict"
    assert unseen not in cache, "a refusal was cached as a verdict"
    assert disk.read_bytes() == before, "a refusal rewrote the cache on disk"


def test_the_status_is_the_last_mark_curl_wrote_not_one_in_the_body(tmp_path, monkeypatch):
    """curl appends the write-out after the body, so the status is the last mark in what it
    printed. A body carrying the mark's own text, as a page quoting it might, is the page: read
    from the first mark, this titled 403 would be read with the 200 its body claims."""
    held = {"checked": "1970-01-01", "title": "Old", "state": "live"}
    corpus = _corpus(tmp_path, dict(held))
    disk = tmp_path / "reference" / "url-liveness.json"
    before = disk.read_bytes()
    body = REFUSAL + ("\n" + A.STATUS_MARK + " 200 application/pdf").encode("utf-8")
    monkeypatch.setattr(A.subprocess, "run", _answer(body, status=403))
    report = {}

    cache, _, unreachable = A.liveness([URL], True, corpus, report)

    assert unreachable == 0 and report["refused"] == [(URL, "HTTP 403")], report
    assert cache[URL] == held
    assert disk.read_bytes() == before


@pytest.mark.parametrize("status, kind, body, expected", [
    # Only a 2xx document is read by its type: an error page with a body of another type is
    # read by its title, so a 404 or a 500 answered in JSON or PDF is not filed live.
    pytest.param(404, "application/json", b'{"error": "not found"}',
                 {"title": "", "state": "DEPRECATED-OR-EMPTY"}, id="404-json"),
    pytest.param(500, "application/pdf", b"%PDF-1.7\n%%EOF\n",
                 {"title": "", "state": "DEPRECATED-OR-EMPTY"}, id="500-pdf"),
    # The type is compared in lower case, and both HTML types are read by their title.
    pytest.param(200, "TEXT/HTML; charset=UTF-8", b"<title>Shouted Type</title>",
                 {"title": "Shouted Type", "state": "live"}, id="upper-case-type"),
    pytest.param(200, "application/xhtml+xml", b"<title>An XHTML Page</title>",
                 {"title": "An XHTML Page", "state": "live"}, id="xhtml"),
    # HTML's tag names are not case-sensitive.
    pytest.param(200, "text/html", b"<HTML><HEAD><TITLE>A Real Page</TITLE></HEAD></HTML>",
                 {"title": "A Real Page", "state": "live"}, id="upper-case-title-tag"),
])
def test_only_a_2xx_document_of_another_type_skips_the_title(tmp_path, monkeypatch, status, kind,
                                                            body, expected):
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "Old", "state": "live"})
    monkeypatch.setattr(A.subprocess, "run", _answer(body, status=status, kind=kind))

    cache, _, unreachable = A.liveness([URL], True, corpus)

    assert unreachable == 0
    assert cache[URL] == dict(expected, checked=datetime.date.today().isoformat())


def test_an_unreadable_cache_is_never_written_over(tmp_path, monkeypatch):
    """A cache that exists and cannot be parsed holds verdicts the run could not read. It was
    rewritten whenever anything was re-checked, so one run replaced a truncated file with its
    own entries, or with {} where it filed nothing, and every verdict the file held was lost."""
    ref = tmp_path / "reference"
    ref.mkdir()
    disk = ref / "url-liveness.json"
    truncated = b'{"https://example.invalid/a/": {"checked": "2026-11-22", "state": "li'
    disk.write_bytes(truncated)
    for answer in (_answer(b"", status="000", code=6), _answer(REFUSAL, status=403),
                   _answer(b"<title>Page</title>")):
        monkeypatch.setattr(A.subprocess, "run", answer)
        A.liveness([URL], True, str(tmp_path))
        assert disk.read_bytes() == truncated


def test_a_run_that_files_nothing_leaves_the_file_as_it_was(tmp_path, monkeypatch):
    """The file is opened for writing only when a verdict was filed. A run whose fetches all
    failed or were refused left every verdict alone and still rewrote the file, so a cache in
    any layout but the one json.dump writes changed on disk."""
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "Old", "state": "live"})
    disk = tmp_path / "reference" / "url-liveness.json"
    before = disk.read_bytes()
    assert before != json.dumps(json.loads(before), indent=1, sort_keys=True).encode("utf-8"), \
        "the seeded cache is in json.dump's own layout, so a rewrite would not show"
    calls = []

    def answer(args, **kwargs):
        calls.append(args[-1])
        status, code = (403, 0) if len(calls) == 1 else ("000", 7)
        return _answer(REFUSAL, status=status, code=code)(args)
    monkeypatch.setattr(A.subprocess, "run", answer)

    A.liveness([URL, "https://example.invalid/b/"], True, corpus)

    assert len(calls) == 2
    assert disk.read_bytes() == before


def test_an_absent_cache_is_started_by_a_verdict_and_by_nothing_else(tmp_path, monkeypatch):
    """Only a missing file leaves the cache writable. A deleted cache comes back with the first
    run that files a verdict, holding exactly that verdict; a run that files nothing, a failed
    fetch or a refusal, leaves it absent. Read as unreadable, a deleted cache never came back."""
    ref = tmp_path / "reference"
    ref.mkdir()
    disk = ref / "url-liveness.json"
    for answer in (_answer(b"", status="000", code=6), _answer(REFUSAL, status=403)):
        monkeypatch.setattr(A.subprocess, "run", answer)
        report = {}
        A.liveness([URL], True, str(tmp_path), report)
        assert not disk.exists(), "a run that filed nothing created the cache"
        assert report["cache"] == "", report
    monkeypatch.setattr(A.subprocess, "run", _answer(b"<title>New Title</title>"))
    report = {}

    A.liveness([URL], True, str(tmp_path), report)

    assert json.loads(disk.read_text(encoding="utf-8")) == {
        URL: {"checked": datetime.date.today().isoformat(), "title": "New Title",
              "state": "live"}}
    assert report["cache"] == "", report
    assert os.listdir(str(ref)) == ["url-liveness.json"], "the write left a file beside it"


def test_a_cache_that_cannot_be_opened_is_never_written_over(tmp_path, monkeypatch):
    """Only a FileNotFoundError leaves the cache writable. Any other error opening it, a
    permission refused among them, means a file holding verdicts the run could not read."""
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "Old", "state": "live"})
    disk = tmp_path / "reference" / "url-liveness.json"
    before = disk.read_bytes()

    def guarded(path, mode="r", *args, **kwargs):
        if os.path.abspath(str(path)) == str(disk) and "w" not in mode:
            raise PermissionError(13, "Permission denied", str(path))
        return open(path, mode, *args, **kwargs)
    # advise.py's own name only, so nothing else in the run is refused.
    monkeypatch.setattr(A, "open", guarded, raising=False)
    monkeypatch.setattr(A.subprocess, "run", _answer(b"<title>New Title</title>"))
    report = {}

    cache, todo, unreachable = A.liveness([URL], True, corpus, report)

    assert todo == [URL] and cache[URL]["title"] == "New Title"
    assert report["cache"] == "unreadable", report
    assert disk.read_bytes() == before, "a cache the run could not open was written over"
    assert os.listdir(str(disk.parent)) == ["url-liveness.json"]


@pytest.mark.parametrize("text", [
    pytest.param("[]", id="a-list"),
    pytest.param("null", id="null"),
    pytest.param('"live"', id="a-string"),
    pytest.param(json.dumps({URL: "live"}), id="a-string-per-url"),
])
def test_a_cache_that_is_not_an_object_of_objects_cannot_be_read(tmp_path, monkeypatch, text):
    """A file that parses is read only as one object per URL. `[]` crashed the run on its first
    lookup, even under --no-verify, with the exit status that means no match."""
    ref = tmp_path / "reference"
    ref.mkdir()
    disk = ref / "url-liveness.json"
    disk.write_text(text, encoding="utf-8")
    monkeypatch.setattr(A.subprocess, "run", _answer(b"<title>New Title</title>"))
    report = {}

    cache, todo, unreachable = A.liveness([URL], True, str(tmp_path), report)

    assert todo == [URL] and cache[URL]["state"] == "live" and unreachable == 0
    assert report["cache"] == "unreadable", report
    assert disk.read_text(encoding="utf-8") == text
    cache, todo, _ = A.liveness([URL], False, str(tmp_path), {})
    assert todo == [URL] and cache == {}


def test_a_write_cut_short_leaves_the_cache_as_it_was(tmp_path, monkeypatch):
    """The cache is written beside itself and moved over. Written in place, a disk filling up
    part-way left a prefix that does not parse, and a cache that does not parse is never written
    again, so every later run re-fetched every URL it printed and kept nothing."""
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "Old", "state": "live"})
    disk = tmp_path / "reference" / "url-liveness.json"
    before = disk.read_bytes()
    dump = A.json.dump

    def full_disk(obj, h, **kwargs):
        h.write('{"' + URL + '": {"chec')
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(A.json, "dump", full_disk)
    monkeypatch.setattr(A.subprocess, "run", _answer(b"<title>New Title</title>"))
    report = {}

    A.liveness([URL], True, corpus, report)

    assert disk.read_bytes() == before, "a write cut short changed the cache on disk"
    assert report["cache"] == "unsaved", report
    assert os.listdir(str(disk.parent)) == ["url-liveness.json"], "the cut write was left behind"
    monkeypatch.setattr(A.json, "dump", dump)
    A.liveness([URL], True, corpus)
    assert json.loads(disk.read_text(encoding="utf-8"))[URL]["title"] == "New Title"


def test_an_answer_with_no_status_files_no_verdict(tmp_path, monkeypatch):
    """Nothing says what answered, so nothing is filed: the status is what tells a refusal from
    the page."""
    held = {"checked": "1970-01-01", "title": "Old", "state": "live"}
    corpus = _corpus(tmp_path, dict(held))
    monkeypatch.setattr(A.subprocess, "run", lambda *a, **k: type(
        "R", (), {"returncode": 0, "stdout": b"<title>No write-out</title>"})())
    report = {}

    cache, todo, unreachable = A.liveness([URL], True, corpus, report)

    assert unreachable == 1 and report["unreachable"] == [(URL, "no HTTP status read")]
    assert cache[URL] == held


def test_the_request_ignores_the_callers_curlrc_and_asks_for_the_status(tmp_path, monkeypatch):
    """curl reads ~/.curlrc unless -q comes first, and only first: a `header = "From: ..."` line
    there would add an address to every request. -w is how the status and type come back."""
    corpus = _corpus(tmp_path, {"checked": "1970-01-01", "title": "", "state": "live"})
    seen = []
    monkeypatch.setattr(A.subprocess, "run", _answer(b"<title>Page</title>", seen=seen))

    A.liveness([URL], True, corpus)

    (args,) = seen
    assert args[:2] == ["curl", "-q"], args
    fmt = args[args.index("-w") + 1]
    assert "%{http_code}" in fmt and "%{content_type}" in fmt and A.STATUS_MARK in fmt
    assert args[-1] == URL


def test_the_header_names_each_host_it_could_not_verify():
    """A count could not tell one dead host from a caller with no network: a lapsed domain
    fails to resolve on every run and prints with no marker. Each host is named with what it
    answered, and an unreachable host beside answered fetches is said to be that host."""
    report = {"unreachable": [("https://lapsed.example/a", "curl exit 6"),
                              ("https://lapsed.example/b", "curl exit 6")],
              "refused": [("https://www.sec.gov/x", "HTTP 403")], "answered": 5}
    line = A.not_verified_text(["u"] * 8, report)
    assert line.startswith("3 URL(s) on 2 host(s), no verdict written"), line
    assert "lapsed.example unreachable (curl exit 6, 2 URLs)" in line, line
    assert "www.sec.gov refused (HTTP 403, 1 URL)" in line, line
    assert "is that host, not the caller's network" in line, line
    offline = A.not_verified_text(["u"], {"unreachable": [("https://a.example/", "curl exit 6")],
                                          "refused": [], "answered": 0})
    assert "the caller's network is the likely cause" in offline, offline
    nocurl = A.not_verified_text(["u", "v"], {"unreachable": [("https://a.example/", A.NO_CURL),
                                                             ("https://b.example/", A.NO_CURL)],
                                              "refused": [], "answered": 0})
    assert nocurl.endswith(". curl could not be started (not installed, not on PATH, or not "
                           "runnable), so no request was sent"), nocurl
    assert "network" not in nocurl, nocurl
    assert A.not_verified_text(["u"], {"unreachable": [], "refused": [], "answered": 1}) \
        == "none - every URL re-checked this run was answered"
    assert A.not_verified_text([], {}) == "none - no URL needed re-checking this run"


# --- end to end: advise.py itself, with a stub curl first on PATH -----------------------------

def _stub_curl(tmp_path, code, body, status=200, kind="text/html; charset=utf-8"):
    """A curl that logs each argument it is given, prints `body`, then expands the -w format it
    was given with `status` and `kind` as curl does, and exits `code`."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "curl-args.log"
    page = tmp_path / "curl-body.html"
    page.write_bytes(body)
    script = bindir / "curl"
    script.write_text(
        "#!{python}\n"
        "import sys\n"
        "args = sys.argv[1:]\n"
        "with open({log!r}, 'a', encoding='utf-8') as h:\n"
        "    for a in args:\n"
        "        h.write(a + '\\n')\n"
        "    h.write('--END-OF-CALL--\\n')\n"
        "out = open({page!r}, 'rb').read()\n"
        "if '-w' in args:\n"
        "    fmt = args[args.index('-w') + 1]\n"
        "    out += (fmt.replace('\\\\n', '\\n').replace('%{{http_code}}', {status!r})\n"
        "            .replace('%{{content_type}}', {kind!r})).encode('utf-8')\n"
        "sys.stdout.buffer.write(out)\n"
        "sys.exit({code})\n".format(python=sys.executable, log=str(log), page=str(page),
                                    status=str(status), kind=kind, code=code),
        encoding="utf-8")
    script.chmod(0o755)
    return str(bindir), log


def _calls(log):
    """Each stub invocation's argument list, in order."""
    if not log.exists():
        return []
    calls, current = [], []
    for line in log.read_text(encoding="utf-8").splitlines():
        if line == "--END-OF-CALL--":
            calls.append(current)
            current = []
        else:
            current.append(line)
    return calls


def _stale_corpus(tmp_path):
    """A copy of the shipped corpus whose every cached verdict is live and stale, so the run
    re-checks every URL it prints and a written verdict is told apart from a held one."""
    corpus = tmp_path / "corpus"
    shutil.copytree(os.path.join(ROOT, "corpus"), str(corpus))
    cache_path = corpus / "reference" / "url-liveness.json"
    cache = json.loads(cache_path.read_text(encoding="utf-8"))
    seeded = {url: {"checked": "1970-01-01", "title": entry.get("title", ""), "state": "live"}
              for url, entry in cache.items()}
    cache_path.write_text(json.dumps(seeded, indent=1, sort_keys=True), encoding="utf-8")
    return corpus, seeded


def _run_advise(corpus, bindir, *extra, path=None):
    """advise.py over PATTERN with `bindir` first on PATH, or with PATH set to `path` alone."""
    env = dict(os.environ)
    env["PATH"] = path if path is not None else bindir + os.pathsep + env.get("PATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    done = subprocess.run([sys.executable, "-B", ADVISE, "--corpus", str(corpus),
                           "--patterns", PATTERN, *extra], capture_output=True, text=True,
                          timeout=300, env=env)
    line = re.search(r"^URL_LIVENESS: (\d+) distinct URLs, (\d+) re-checked this run, (\d+) "
                     r"unreachable this run \(network, not a verdict\)", done.stdout, re.M)
    assert line, done.stdout[:2500] + done.stderr[-2000:]
    return done, [int(n) for n in line.groups()]


def test_an_offline_run_end_to_end_files_nothing_and_says_so(tmp_path):
    """A curl exiting 6 for every URL, as with no network: the run that filed live sources as
    DEPRECATED-OR-EMPTY under a header saying 0 unreachable."""
    corpus, seeded = _stale_corpus(tmp_path)
    bindir, log = _stub_curl(tmp_path, 6, b"")
    with open(BUNDLE_CACHE, encoding="utf-8") as h:
        before = h.read()

    done, (urls, rechecked, unreachable) = _run_advise(corpus, bindir)

    assert done.returncode == 0, done.stderr[-2000:]
    calls = _calls(log)
    assert calls, "the stub curl was never run, so this test proved nothing"
    assert rechecked == len(calls) > 0
    assert unreachable == rechecked, \
        "a failed curl was not counted unreachable: {} of {}".format(unreachable, rechecked)
    named = re.search(r"^URL_NOT_VERIFIED: (.*)$", done.stdout, re.M).group(1)
    assert named.startswith("{} URL(s) on ".format(rechecked)), named
    assert "unreachable (curl exit 6, " in named and "network is the likely cause" in named, named
    assert "DEPRECATED-OR-EMPTY" not in done.stdout, "an offline run filed a source as dead"
    assert "<<< " not in done.stdout.split("=== END HEADER ===")[1], \
        "an offline run marked a reference line"
    on_disk = json.loads((corpus / "reference" / "url-liveness.json").read_text(encoding="utf-8"))
    assert on_disk == seeded, "an offline run wrote a verdict to the cache"
    with open(BUNDLE_CACHE, encoding="utf-8") as h:
        assert h.read() == before, "a --corpus run wrote to the installed bundle's cache"


@pytest.mark.parametrize("body, state, title", [
    pytest.param(b"<html><title>Stub page</title></html>", "live", "Stub page", id="titled"),
    pytest.param(b"", "DEPRECATED-OR-EMPTY", "", id="empty"),
])
def test_a_run_that_reaches_the_page_end_to_end_still_files_its_verdict(tmp_path, body, state,
                                                                        title):
    """The same run with a curl that succeeds, so the offline test above is not vacuous: the
    stub is the curl advise.py runs, and a page reached is still filed, an empty one as
    DEPRECATED-OR-EMPTY, which is the signal the cache exists for."""
    corpus, seeded = _stale_corpus(tmp_path)
    bindir, log = _stub_curl(tmp_path, 0, body)

    done, (urls, rechecked, unreachable) = _run_advise(corpus, bindir)

    assert done.returncode == 0, done.stderr[-2000:]
    calls = _calls(log)
    assert rechecked == len(calls) > 0 and unreachable == 0
    on_disk = json.loads((corpus / "reference" / "url-liveness.json").read_text(encoding="utf-8"))
    today = datetime.date.today().isoformat()
    for args in calls:
        url = args[-1]
        assert on_disk[url] == {"checked": today, "title": title, "state": state}, url
    printed = done.stdout.count("<<< DEPRECATED-OR-EMPTY")
    assert (printed > 0) == (state == "DEPRECATED-OR-EMPTY")
    assert "URL_NOT_VERIFIED: none - every URL re-checked this run was answered" in done.stdout


def test_a_pdf_answer_end_to_end_is_filed_live(tmp_path):
    """The same run with a curl answering every URL as a PDF does: each is filed live with no
    title, and no reference line is marked."""
    corpus, seeded = _stale_corpus(tmp_path)
    bindir, log = _stub_curl(tmp_path, 0, b"%PDF-1.7\n%%EOF\n", kind="application/pdf")

    done, (urls, rechecked, unreachable) = _run_advise(corpus, bindir)

    assert done.returncode == 0, done.stderr[-2000:]
    calls = _calls(log)
    assert rechecked == len(calls) > 0 and unreachable == 0
    on_disk = json.loads((corpus / "reference" / "url-liveness.json").read_text(encoding="utf-8"))
    today = datetime.date.today().isoformat()
    for args in calls:
        assert on_disk[args[-1]] == {"checked": today, "title": "", "state": "live",
                                     "content_type": "application/pdf"}, args[-1]
    assert "<<< " not in done.stdout.split("=== END HEADER ===")[1]


def test_a_refusing_site_end_to_end_files_nothing_and_names_its_hosts(tmp_path):
    """A stub answering every URL with a titled 403: nothing is filed, the header counts each
    as refused rather than unreachable, URL_NOT_VERIFIED names every host, and no reference
    line is marked."""
    corpus, seeded = _stale_corpus(tmp_path)
    bindir, log = _stub_curl(tmp_path, 0, REFUSAL, status=403)

    done, (urls, rechecked, unreachable) = _run_advise(corpus, bindir)

    assert done.returncode == 0, done.stderr[-2000:]
    calls = _calls(log)
    assert rechecked == len(calls) > 0 and unreachable == 0
    refused = re.search(r", (\d+) refused this run \(the site declined the request, not a "
                        r"verdict\)", done.stdout)
    assert refused and int(refused.group(1)) == rechecked, done.stdout[:2500]
    named = re.search(r"^URL_NOT_VERIFIED: (.*)$", done.stdout, re.M).group(1)
    hosts = {re.match(r"https?://([^/]+)", args[-1]).group(1) for args in calls}
    for host in hosts:
        assert "{} refused (HTTP 403, ".format(host) in named, (host, named)
    assert "Undeclared Automated Tool" not in done.stdout
    assert "<<< " not in done.stdout.split("=== END HEADER ===")[1]
    on_disk = json.loads((corpus / "reference" / "url-liveness.json").read_text(encoding="utf-8"))
    assert on_disk == seeded, "a refusal wrote a verdict to the cache"


def test_a_run_with_no_curl_end_to_end_names_curl_not_the_network(tmp_path):
    """curl is the bundle's one external dependency. With none on PATH every re-check fails to
    start, nothing is filed, and URL_NOT_VERIFIED says curl could not be started, where it
    said the caller's network was the likely cause of what no request had tried."""
    corpus, seeded = _stale_corpus(tmp_path)
    empty = tmp_path / "empty-bin"
    empty.mkdir()

    done, (urls, rechecked, unreachable) = _run_advise(corpus, str(empty), path=str(empty))

    assert done.returncode == 0, done.stderr[-2000:]
    assert rechecked == unreachable > 0
    named = re.search(r"^URL_NOT_VERIFIED: (.*)$", done.stdout, re.M).group(1)
    assert "unreachable ({}, ".format(A.NO_CURL) in named, named
    assert named.endswith(". curl could not be started (not installed, not on PATH, or not "
                          "runnable), so no request was sent"), named
    assert "network" not in named, named
    on_disk = json.loads((corpus / "reference" / "url-liveness.json").read_text(encoding="utf-8"))
    assert on_disk == seeded


@pytest.mark.parametrize("text, extra", [pytest.param("", (), id="zero-bytes"),
                                         pytest.param("[]", ("--no-verify",),
                                                      id="a-list-under-no-verify")])
def test_an_unreadable_cache_end_to_end_is_named_and_left_as_it_was(tmp_path, text, extra):
    """A zero-byte cache read, run after run, as every printed URL re-checked and every one
    answered, with nothing saying no verdict was kept; a cache holding `[]` crashed the run.
    Both runs finish, leave the file as it was, and say so after the cache's path."""
    corpus, _ = _stale_corpus(tmp_path)
    disk = corpus / "reference" / "url-liveness.json"
    disk.write_text(text, encoding="utf-8")
    bindir, log = _stub_curl(tmp_path, 0, b"<title>Stub page</title>")

    done, (urls, rechecked, unreachable) = _run_advise(corpus, bindir, *extra)

    assert done.returncode == 0, done.stderr[-2000:]
    assert ("cache at {} (unreadable: left as it was, nothing written, so no verdict is kept "
            "between runs)".format(disk)) in done.stdout, done.stdout[:2500]
    assert disk.read_text(encoding="utf-8") == text
    calls = _calls(log)
    if extra:
        assert rechecked == 0 and not calls
    else:
        assert rechecked == len(calls) > 0 and unreachable == 0


def test_no_verify_prints_a_stale_verdict_with_its_marker_and_says_so(tmp_path):
    """Under --no-verify the header said every URL with no fresh verdict printed with no
    marker. One the cache lacks does; a stale verdict prints with the marker it carries."""
    corpus, seeded = _stale_corpus(tmp_path)
    bindir, log = _stub_curl(tmp_path, 6, b"")
    first, _ = _run_advise(corpus, bindir, "--no-verify")
    body = first.stdout.split("=== END HEADER ===")[1]
    # An ATT&CK line made stale and not live, and a record line the cache is made to lack.
    dead_tid, dead = re.search(r"^   (T[0-9.]+) +(https?://\S+)$", body, re.M).groups()
    gone = re.search(r"^   \[[A-Z?]+\] obs-.* \| (https?://\S+)$", body, re.M).group(1)
    cache = dict(seeded)
    cache[dead] = {"checked": "1970-01-01", "title": "", "state": "DEPRECATED-OR-EMPTY"}
    del cache[gone]
    (corpus / "reference" / "url-liveness.json").write_text(
        json.dumps(cache, indent=1, sort_keys=True), encoding="utf-8")

    done, (printed, rechecked, unreachable) = _run_advise(corpus, bindir, "--no-verify")

    assert done.returncode == 0, done.stderr[-2000:]
    assert not _calls(log), "--no-verify ran curl"
    found = re.search(r"^URL_LIVENESS: .*, (\d+) with no fresh verdict in the cache and printed "
                      r"unchecked: a stale verdict with its old marker, a URL the cache lacks "
                      r"with none, ", done.stdout, re.M)
    assert found and int(found.group(1)) == printed, done.stdout[:2500]
    body = done.stdout.split("=== END HEADER ===")[1]
    assert re.search(r"^   {} +{}  <<< DEPRECATED-OR-EMPTY$".format(
        re.escape(dead_tid), re.escape(dead)), body, re.M), body[:3000]
    assert re.search(r"^   \[[A-Z?]+\] obs-.* \| {}$".format(re.escape(gone)), body, re.M), \
        body[:3000]


BROWSER_TOKENS = re.compile(r"(?i)mozilla|applewebkit|gecko|khtml|chrome|safari|firefox|edg/|"
                            r"opera|trident|msie")
CONTACT = re.compile(r"(?i)@|mailto:|https?://|\+http|www\.")


def test_the_liveness_request_names_itself_and_carries_no_contact_address(tmp_path):
    """The request says what it is, and nothing in it is anybody's address.

    advise.py sent a desktop Chrome User-Agent, which presents a script as a person's browser,
    and presenting a script as a browser to pass a site's refusal is working around it. A
    contact address in its place is no better here: the check runs on the caller's machine,
    and the address would be the caller's, sent to every cited publisher unasked. -q comes
    first, so nothing in the caller's ~/.curlrc is added to the request.
    """
    corpus, _ = _stale_corpus(tmp_path)
    bindir, log = _stub_curl(tmp_path, 0, b"<title>Stub page</title>")

    done, _ = _run_advise(corpus, bindir)

    assert done.returncode == 0, done.stderr[-2000:]
    calls = _calls(log)
    assert calls
    for args in calls:
        url = args[-1]
        assert url.startswith("https://") or url.startswith("http://"), args
        assert args[0] == "-q", "curl reads the caller's ~/.curlrc without -q first: {}".format(args)
        agents = [args[i + 1] for i, a in enumerate(args[:-1])
                  if a in ("-A", "--user-agent")]
        headers = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-H", "--header")]
        agents += [h.split(":", 1)[1].strip() for h in headers
                   if h.lower().startswith("user-agent:")]
        assert len(agents) == 1, "expected one declared User-Agent, got {}".format(agents)
        agent = agents[0]
        assert not BROWSER_TOKENS.search(agent), "a browser User-Agent: " + agent
        assert "cortex-platform-advisory-consultant" in agent, "the client does not name itself"
        assert not any(h.lower().startswith("from:") for h in headers), headers
        for arg in args[:-1]:
            assert not CONTACT.search(arg), "an address in the request: " + arg
    assert A.UA == agent
