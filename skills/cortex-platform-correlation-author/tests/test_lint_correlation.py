# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The predicates, tested where they live.

These arrived from a pack-building method at 0.3.0, alongside the code they exercise. They were
written there because this bundle did not exist, and leaving them behind would have meant that
method's suite failing whenever this skill was not installed beside it -- 104 tests red for a
reason that is a statement about a workstation rather than about any content.

What stayed with that method is what tests ITS use of these predicates: that its gate passes the
modelled map in, that it emits the A41 notice rather than passing in silence, and that an absent
instrument degrades to a notice rather than refusing a pack. That split follows the code -- the
instrument decides what is TRUE, the gate decides what to DO about it.
"""

import pathlib
import re
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "scripts"))
import lint_correlation  # noqa: E402



# --- correlations, shared with lint_correlation.py --------------------------------

def test_suppression_field_not_emitted(tmp_path):
    """A comp with no by clause emits only its aggregate aliases, so the rule never runs."""
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "suppression_enabled": True,
        "suppression_fields": ["xdm.source.user.username"],
        "xql_query": "dataset = x\n| comp count() as hits\n",
    })
    assert any("WILL NOT RUN" in p for p in problems)


def test_suppression_field_emitted_by_a_by_clause_passes(tmp_path):
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "suppression_enabled": True,
        "suppression_fields": ["user"],
        "xql_query": "dataset = x\n| comp count() as hits by user\n",
    })
    assert not any("WILL NOT RUN" in p for p in problems)


def test_undocumented_threshold(tmp_path):
    problems = lint_correlation.correlation_problems(
        {"name": "r", "xql_query": "dataset = x\n| filter n > 5\n"})
    assert any("where it came from" in p for p in problems)


def test_documented_threshold_passes(tmp_path):
    """Provenance is written as a comment, so the check must read the comments too."""
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "xql_query": "// threshold chosen, no gap in the distribution\n"
                     "dataset = x\n| filter n > 5\n",
    })
    assert not any("where it came from" in p for p in problems)


def test_corroboration_claim_without_a_link(tmp_path):
    """The provenance claim, corroborated against observed. The claim is the stronger of the two
    provenance kinds, so it is the one that must be checkable."""
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "xql_query": "// Basis: library pattern, corroborated by external rule sets\n"
                     "datamodel dataset = x\n| filter a != null\n",
    })
    assert any("cannot be checked" in p for p in problems)


def test_corroboration_claim_with_a_link_passes(tmp_path):
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "xql_query": "// Basis:  corroborated. CISA AA25-239A\n"
                     "// Source: https://www.cisa.gov/news-events/x\n"
                     "datamodel dataset = x\n| filter a != null\n",
    })
    assert not any("cannot be checked" in p for p in problems)


def test_own_observation_needs_no_link(tmp_path):
    """The cry-wolf case. A rule based on this estate's own measurement has no
    external link to give, and a blanket URL requirement would flag it."""
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "xql_query": "// Basis: observed on this estate, no external rule carries it\n"
                     "datamodel dataset = x\n| filter a != null\n",
    })
    assert not any("cannot be checked" in p for p in problems)


# A DENIAL of corroboration is not a claim of it, and the first version of this check could not
# tell them apart. It flagged a rule for the sentence in which it disclaims the support it was
# being accused of claiming, which meant precise provenance failed the gate and silence passed
# it. Both directions are parametrised here because the class regresses silently: a scope that
# is too tight brings the false positive back, and a scope that is too loose (a negation
# anywhere in the block, or anywhere in the sentence) lets the three real claims through.
CORROBORATION_CASES = [
    # --- asserts corroboration, cites nothing. All three are real shipped provenance. ---
    ("FLAG", "Basis: corroborated by external rule sets. No incident in the consulted "
             "material sits behind this specific shape, so it is recognised rather than "
             "observed."),
    ("FLAG", "Basis: repeated authentication failure is corroborated. Keying on BREADTH "
             "rather than attempt count is our own refinement and is not separately "
             "evidenced."),
    ("FLAG", "Basis: library pattern. Corroborated by external rule sets, but no incident "
             "sits behind it. Those are different claims and only the second is evidence."),
    # A negation elsewhere in the same SENTENCE does not disclaim the claim before it.
    ("FLAG", "Basis: corroborated by rule sets with no incident behind it."),
    ("FLAG", "Basis: no incident, but a Sigma rule covers this shape."),
    ("FLAG", "Basis: CISA advisory AA25-239A describes this shape."),
    # --- denies corroboration. The case that used to fail. ---
    ("PASS", "Basis: ORIGINAL. Reasoned by analogy to mailbox forwarding rules, where "
             "altering an existing delivery path needs no new object. Named rather than "
             "given a loose technique citation implying corroboration it does not have."),
    ("PASS", "Basis: not corroborated by any rule set we could find."),
    ("PASS", "Basis: carries no corroboration."),
    ("PASS", "Basis: a refinement, and it inherits none of that corroboration."),
    ("PASS", "Basis: no rule library ships this shape."),
    ("PASS", "Basis: ORIGINAL. Nothing published covers this shape."),
    ("PASS", "Corroboration: none."),
    ("PASS", "Basis: no CISA advisory covers this."),
    # Shipped provenance, quoted from rules that today pass only because their block happens
    # to carry a URL. They are the style the check must protect, so they are tested WITHOUT
    # the link that is currently doing the protecting.
    ("PASS", "Corroboration: NONE FOUND."),
    ("PASS", "Corroboration: ESSENTIALLY NONE."),
    ("PASS", "Public rule sets do not carry this shape."),
    ("PASS", "Advisory review found NO external rule set and NO published incident for a "
             "privileged account bypassing the identity provider in a SaaS product."),
    ("PASS", "Basis: this inversion is our own and inherits none of that corroboration."),
    # ... and the same field saying the strongest thing a provenance block can say, which the
    # claim pattern cannot see in the value because the value is one word.
    ("FLAG", "Corroboration: STRONG."),
    ("FLAG", "Corroboration: YES."),
    # Corroborated against observed, exactly: the refinement inherits nothing, but the BASE claim
    # is still a claim and still owes a link. Both halves are in one line here, and only the
    # first half flags.
    ("FLAG", "Basis: the mail form is corroborated; this form inherits none of it."),
    # "yet" is a contrast word and a temporal adverb, and treating it as a clause break turns
    # a denial into a bare claim. Its contrastive use follows a comma, which already breaks.
    ("PASS", "Basis: not yet corroborated."),
    ("FLAG", "Basis: corroborated, yet no incident sits behind it."),
]


@pytest.mark.parametrize("verdict,provenance", CORROBORATION_CASES)
def test_corroboration_claim_is_told_apart_from_its_denial(verdict, provenance):
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "xql_query": "// PROVENANCE\n//   %s\ndatamodel dataset = x\n| filter a != null\n"
                     % provenance,
    })
    flagged = any("cannot be checked" in p for p in problems)
    assert flagged == (verdict == "FLAG"), provenance


def test_a_claim_that_wraps_onto_a_continuation_line_is_read_as_one_clause():
    """Provenance wraps. Reading each comment LINE separately would split a denial from the
    claim it denies and flag it; joining every line into one blob would let the next labelled
    field's words disclaim the previous field's claim."""
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "xql_query": "// PROVENANCE\n"
                     "//   Basis:     named rather than given a loose technique citation\n"
                     "//              implying corroboration it does not have.\n"
                     "datamodel dataset = x\n| filter a != null\n",
    })
    assert not any("cannot be checked" in p for p in problems)


def test_a_denial_in_the_next_field_does_not_excuse_the_field_before_it():
    """The other half of the same join. `Threshold: none` must not disclaim `Basis:
    corroborated` just because it is the next line."""
    problems = lint_correlation.correlation_problems({
        "name": "r",
        "xql_query": "// PROVENANCE\n"
                     "//   Basis:     corroborated by external rule sets\n"
                     "//   Threshold: none\n"
                     "datamodel dataset = x\n| filter a != null\n",
    })
    assert any("cannot be checked" in p for p in problems)


def test_null_key_that_still_parses(tmp_path):
    """Parses cleanly, so nothing raises, and the rule installs incomplete."""
    problems = lint_correlation.correlation_problems({"name": None, "xql_query": "dataset = x"})
    assert any("loads as null" in p for p in problems)


# --- A22's second field, user_defined_category ---------------------------------------
#
# `alert_category: User Defined` takes the category from the field named in
# `user_defined_category`, so that field must be one the query RETURNS. Nothing caught this:
# validate passed, the audit passed, the gate passed, the pack installed and the correlation
# ran and FIRED. The only symptom was a missing category on the alert record, after
# deployment, where a person had to notice it. It reached a live tenant.

def _cat(query, field="xdm.alert.category", category="User Defined"):
    return {"name": "r", "alert_category": category,
            "user_defined_category": field, "xql_query": query}


# datasets: testpack_raw is modelled and sets xdm.event.type; testpack_two is modelled and
# sets nothing useful; testpack_none is modelled by nobody.
MODELLED = {"testpack_raw": {"xdm.event.type", "xdm.source.user.username"},
            "testpack_two": {"xdm.event.id"}}


def test_category_field_omitted_by_the_projection_is_caught():
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n"
        "| filter xdm.event.type = \"x\"\n"
        "| fields xdm.event.id, xdm.event.type\n"), MODELLED)
    assert any("does not emit" in p for p in problems)


def test_category_field_named_in_the_projection_passes():
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n"
        "| fields xdm.event.id, xdm.alert.category\n"), MODELLED)
    assert not problems


def test_a_comp_emits_only_its_aliases_and_by_keys():
    """The same fact as A22, wearing a different hat. The field is FILTERED on, which reads
    as if the query knows about it, and a comp emits none of that."""
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n"
        "| filter xdm.target.resource.type = \"webhook\"\n"
        "| comp count() as hits by xdm.source.user.username\n",
        field="xdm.target.resource.type"), MODELLED)
    assert any("does not emit" in p for p in problems)


def test_the_worked_fix_adding_the_pinned_field_to_the_by_clause_passes():
    """Where a filter already pins a field to one value, adding it to `by` makes it emitted
    and changes no grouping, because the value is constant within the rule."""
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n"
        "| filter xdm.target.resource.type = \"webhook\"\n"
        "| comp count() as hits by xdm.source.user.username, xdm.target.resource.type\n",
        field="xdm.target.resource.type"), MODELLED)
    assert not problems


def test_a_wildcard_does_not_conjure_a_field_the_model_never_set():
    """Where 36 of the shipped rules sat. `xdm.*` returns what the data model set."""
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n| fields xdm.*\n"), MODELLED)
    assert any("no modelling rule assigns" in p for p in problems)


def test_a_wildcard_passes_when_the_model_does_set_the_field():
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n| fields xdm.*\n",
        field="xdm.event.type"), MODELLED)
    assert not problems


def test_an_unmodelled_dataset_is_unknown_rather_than_broken():
    """The cry-wolf guard. Nothing models this dataset, so nothing can be concluded, and a
    gate that guesses here fails correct rules and gets switched off."""
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_none\n| fields xdm.*\n"), MODELLED)
    assert not problems


def test_a_dataset_whose_model_yielded_no_fields_is_unknown_not_broken():
    """The parser-failure guard. Every way the .xif side can go wrong collapses to one
    symptom, an empty set, and the finding then reads as "this pack is broken" rather than
    "the tool is". That is the report that gets a gate switched off."""
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_empty\n| fields xdm.*\n"),
        dict(MODELLED, testpack_empty=set()))
    assert not problems


def test_without_the_model_mapping_the_second_check_cannot_run():
    assert not lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n| fields xdm.*\n"), None)


def test_a_category_that_is_not_user_defined_is_not_checked():
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n| fields xdm.event.id\n",
        category="CREDENTIAL_ACCESS"), MODELLED)
    assert not problems


def test_user_defined_with_no_field_named_is_caught():
    problems = lint_correlation.category_problems(_cat(
        "datamodel dataset = testpack_raw\n", field=""), MODELLED)
    assert any("no field to take the category from" in p for p in problems)


def test_query_datasets_ignores_comments():
    q = ("// Basis: replaces the old dataset = decommissioned_raw rule\n"
         "datamodel dataset = testpack_raw\n| fields xdm.*\n")
    assert lint_correlation.query_datasets(q) == {"testpack_raw"}


# --- The playbook input-defaults law, RETIRED, and the tests with it -----------------
#
# The input-defaults rule was cortex-platform-playbook-author's. They took it in their 0.3.0 as
# `_default_resolves_empty`, and both implementations were run over the same 26 shapes with zero
# disagreements before ours came out. Two copies of one rule with nothing comparing them is the
# defect this suite already exists to prevent, so the copy went rather than the coverage.

# --- N21, a query fragment that leaked into prose ------------------------------------

def test_a_query_fragment_appended_to_a_description_is_caught():
    """The real defect, verbatim in shape: a patch script's `by` pattern matched "bounded by the
    size of the estate" in a description and appended the field to the sentence. The rule still
    parsed, still installed, and the script reported success on all five it broke."""
    doc = {"description": "Detects one account reaching a large share of the estate, bounded by "
                          "the size of the estate rather than by an observed rate., xdm.event.type"}
    assert any("QUERY TEXT" in p for p in lint_correlation.prose_problems(doc))


def test_a_pipeline_stage_inside_prose_is_caught():
    doc = {"alert_description": "Something went wrong here | comp count() as n by xdm.source.ipv4"}
    assert any("QUERY TEXT" in p for p in lint_correlation.prose_problems(doc))


@pytest.mark.parametrize("text", [
    "Detects one account reaching a large share of the device estate within a day.",
    "Groups by actor and source address, then filters to the top talkers.",
    "Bounded by the size of the estate rather than by an observed rate.",
])
def test_prose_that_merely_describes_the_query_is_not_flagged(text):
    """A checker that fires on correct prose gets muted, and a muted checker protects nothing.
    These sentences use the query's own vocabulary and are all correct."""
    assert lint_correlation.prose_problems({"description": text}) == []


def test_a_non_string_prose_field_does_not_crash():
    assert lint_correlation.prose_problems({"description": None, "name": 12}) == []


# --- the suppression key against its own group -----------------------------------------
#
# A key NARROWER than the by-clause CAN merge groups the query separated and report whichever
# the run emitted first. Reported as a NOTICE, not a refusal, and that is the whole lesson of
# the release that first carried it: it shipped refusing, on a changelog claim that it "refuses
# nothing today", which was never measured against an estate. Run over one, it refused dozens
# of rules, several of them correct. The predicate is only half decidable -- the collision is
# impossible where the omitted fields are FUNCTIONALLY DETERMINED by the key, and no static read
# settles that in general.

_ROLLUP_Q = ("datamodel dataset = demo_rollup_raw\n"
             "| comp count() as n by application, finding, os_family, event.type\n"
             "| fields application, finding, os_family, event.type, n\n")


def _sup(sup, query=_ROLLUP_Q, enabled=True):
    return {"name": "r", "suppression_enabled": enabled,
            "suppression_fields": sup, "xql_query": query}


def _narrow(doc):
    return [n for n in lint_correlation.suppression_notices(doc, {}) if "NARROWER" in n]


def test_the_narrow_key_finding_never_refuses():
    """It is a notice. A refusal here refused dozens of rules over one estate, several correct."""
    assert [p for p in lint_correlation.correlation_problems(
        _sup(["application", "finding"]), {}) if "NARROWER" in p] == []


def test_the_narrow_key_notice_keeps_its_advice_and_carries_no_corpus_count():
    """The notice tells an author the odds before telling them what makes the key fine or
    real, and that advice is what an author acts on. Until 0.12.2 it gave the odds as a count
    from one estate's audit, which a reader of the published bundle cannot see or check; it
    now says what that audit found without the count, and a count does not come back."""
    notes = _narrow(_sup(["application", "finding"]))
    assert len(notes) == 1
    note = notes[0]
    assert ("CHECK, do not assume: across one estate, most findings of this kind were false "
            "positives, so the odds are it is fine.") in note
    assert "It is REAL when" in note and "That last case warns instead of noting." in note
    assert not re.search(r"\b\d+ false positives|positives in \d+|\b\d+ of \d+\b", note), note


def test_the_exemption_follows_a_bare_alias():
    """Mirrors `_is_entity`. A key is frequently an alias the query alters into existence, and
    reading only the name would call a unique key narrow."""
    q = "datamodel dataset = x\n| alter k = xdm.event.id\n| comp count() as n by k, host\n"
    assert lint_correlation._is_unique_identifier("k", q)
    assert _narrow(_sup(["k"], q)) == []


def test_an_alias_to_a_bare_column_is_not_assumed_unique():
    """`record_id = to_string(id)` is NOT exempted, deliberately. `UNIQUE_SHAPED`'s own comment
    says an event id is per-event on one vendor and the log TYPE id on another, so accepting a
    bare `id` by its name is the trap that constant documents. It stays a notice, which is the
    honest verdict: the check cannot tell, and says so."""
    q = ("dataset = management_auditing\n| alter record_id = to_string(id)\n"
         "| comp count() as n by actor, src, record_id\n")
    assert not lint_correlation._is_unique_identifier("record_id", q)
    assert len(_narrow(_sup(["record_id"], q))) == 1


def test_an_omitted_container_warns_rather_than_notes():
    """The scope-versus-attribute split, and the reason this warns at all.

    Audited across one estate, most subset findings were false positives and a few were real.
    The real ones the author chose to FIX AND DEPLOY all had a CONTAINER as the omitted field --
    an account, a workspace. Two findings in two containers are the same condition in two
    places, and collapsing them makes one invisible. The real ones left alone were attributes of
    an actor the key already named, which is a judgement no static read settles."""
    q = ("datamodel dataset = pk_raw\n| comp count() as n by xdm.source.user.username, "
         "xdm.target.resource.parent_id\n")
    doc = _sup(["xdm.source.user.username"], q)
    channel = []
    notes = [n for n in lint_correlation.suppression_notices(doc, {}, channel)
             if "NARROWER" in n]
    assert len(channel) == 1 and "CONTAINER" in channel[0]
    assert notes == [], "a finding that warned must not also note: that is one fault twice"


def test_a_field_the_rule_pins_to_one_literal_cannot_partition():
    """Mechanism (2). `xdm.event.type` was the omitted field in most of that audit's
    non-unique-id findings, and a rule that filters it to one value has only one group along
    that axis."""
    q = ('datamodel dataset = cf_raw\n| filter xdm.event.type = "authentication"\n'
         "| comp count() as n by xdm.source.user.username, xdm.event.type\n")
    assert lint_correlation._filter_pinned(q) == {"xdm.event.type"}
    assert _narrow(_sup(["xdm.source.user.username"], q)) == []


def test_a_filter_stage_carrying_or_pins_nothing():
    """`x = "a" or x = "b"` leaves two values open. A wrong exemption HIDES a real finding, so
    this errs toward reporting."""
    q = ('datamodel dataset = cf_raw\n| filter xdm.event.type = "a" or xdm.event.type = "b"\n'
         "| comp count() as n by xdm.source.user.username, xdm.event.type\n")
    assert lint_correlation._filter_pinned(q) == set()
    assert len(_narrow(_sup(["xdm.source.user.username"], q))) == 1


def test_a_filter_after_the_comp_pins_nothing():
    """It cannot constrain what the aggregation already grouped."""
    q = ("datamodel dataset = cf_raw\n| comp count() as n by u, xdm.event.type\n"
         '| filter xdm.event.type = "authentication"\n')
    assert lint_correlation._filter_pinned(q) == set()


def test_a_key_outside_the_by_clause_is_not_reported_twice():
    """That is the not-emitted defect, which already refuses with a better message."""
    doc = _sup(["application", "nonexistent"])
    assert _narrow(doc) == []
    assert any("WILL NOT RUN" in p
               for p in lint_correlation.correlation_problems(doc, {}))


def test_a_rule_with_no_comp_has_no_group_to_be_narrower_than():
    q = "dataset = x\n| filter a = 1\n| fields record_id\n"
    assert _narrow(_sup(["record_id"], q)) == []
    assert lint_correlation.comp_by_fields(q) is None


def test_the_group_is_the_LAST_comp_not_the_first():
    """An earlier comp's keys are aggregated away before the last one runs."""
    q = ("datamodel dataset = x\n| comp count() as a by u, h\n"
         "| comp max(a) as m by u\n| fields u, m\n")
    assert lint_correlation.comp_by_fields(q) == {"u"}
    assert _narrow(_sup(["u"], q)) == []


# --- A41, the suppression key names the entity ---------------------------------------

def _corr(sup, query="| comp count() as n by xdm.source.user.username", enabled=True):
    return {"suppression_enabled": enabled, "suppression_fields": sup, "xql_query": query}


# A41's vocabulary is `xdm.*` names, and those exist only where a modelling rule assigns
# them. On a dataset nothing models, no honest key can pass and the only route to green is to
# alter an xdm.* field into the correlation and key on the fiction. Reported by the pack session
# against CortexManagementAuditing, whose dataset the platform refuses to model by name.

_RAW_Q = ('dataset = management_auditing\n| alter actor = to_string(user_name)\n'
          '| comp count() as n by actor, source_ip')
_FICTION_Q = _RAW_Q + '\n| alter xdm.target.resource.id = to_string(id)'
_UNMODELLED = {"acme_fw_raw": {"xdm.source.ipv4"}}          # management_auditing absent
_MODELLED = {"management_auditing": {"xdm.event.id"}}


def test_a41_does_not_refuse_a_key_on_a_dataset_nothing_models():
    """The correct key failed and a fiction passed. `model_assignments` already says a dataset
    absent from the map is UNKNOWN rather than broken; A41 was the check calling unknown
    broken."""
    doc = _corr(["actor", "source_ip"], _RAW_Q)
    assert lint_correlation.suppression_problems(doc, _UNMODELLED) == []
    notices = lint_correlation.suppression_notices(doc, _UNMODELLED)
    assert len(notices) == 1 and "not evaluable" in notices[0]


def test_the_a41_notice_is_not_clearable_by_altering_an_xdm_name():
    """The property the reporting session asked for. The first version of this gated the notice
    on "names no entity", which rewarded the fiction: altering `xdm.target.resource.id` into the
    correlation made entities non-empty, so it took neither notice nor refusal and came out
    better than an honest key. Both must report."""
    fiction = _corr(["xdm.target.resource.id"], _FICTION_Q)
    assert lint_correlation.suppression_problems(fiction, _UNMODELLED) == []
    notices = lint_correlation.suppression_notices(fiction, _UNMODELLED)
    assert len(notices) == 1, "the fiction escaped the notice"
    assert "can only have been introduced by an `| alter`" in notices[0]


def test_a41_stays_strict_where_the_dataset_is_modelled():
    """The narrowing must not weaken the law where it can actually be judged."""
    doc = _corr(["severity", "protocol"], "datamodel dataset = management_auditing")
    assert len(lint_correlation.suppression_problems(doc, _MODELLED)) == 1
    assert lint_correlation.suppression_notices(doc, _MODELLED) == []


def test_a41_treats_an_unknown_dataset_as_judgeable():
    """`query_datasets` returns empty for UNKNOWN, and its docstring says the caller must not
    read that as "reads nothing". An unreadable query must not buy a free pass."""
    doc = _corr(["severity"], "| comp count() as n by severity")
    assert len(lint_correlation.suppression_problems(doc, _UNMODELLED)) == 1
    assert lint_correlation.suppression_notices(doc, _UNMODELLED) == []


# 0.11.0: a `datamodel` read of a dataset nothing in the repository models is modelled by the
# PLATFORM. The pack-building session reported on 2026-11-05 that every rule of a pack reading
# `datamodel dataset = panw_ngfw_*` -- datasets the platform models natively, so absent from the
# repository's map -- drew "A41 not evaluable ... can only have been introduced by an `| alter`",
# one of them on a key naming no `xdm.*` field at all. The names come from the platform's model.

_PLATFORM_Q = ("datamodel dataset = vendor_fw_threat_raw\n"
               "| alter host_ipv4 = xdm.source.ipv4, host_ipv6 = xdm.source.ipv6\n"
               "| comp count() as hits, latest(xdm.alert.original_threat_name) as newest_family "
               "by host_ipv4, host_ipv6\n"
               "| alter corroborated = if(hits > 1, true, false)\n"
               "| fields host_ipv4, host_ipv6, newest_family, corroborated, hits\n")
_PLATFORM_KEY = ["host_ipv4", "host_ipv6", "newest_family", "corroborated"]


def test_a41_judges_a_datamodel_read_of_a_dataset_only_the_platform_models():
    doc = _corr(_PLATFORM_KEY, _PLATFORM_Q)
    assert lint_correlation._a41_unjudgeable_dataset(doc, _UNMODELLED) is None
    assert lint_correlation.suppression_problems(doc, _UNMODELLED) == []
    notices = lint_correlation.suppression_notices(doc, _UNMODELLED)
    assert not [n for n in notices if "not evaluable" in n], notices
    assert not [n for n in notices if "introduced by an `| alter`" in n], notices


def test_a41_still_refuses_a_class_key_on_a_platform_modelled_dataset():
    """Judged normally means judged: on a `datamodel` read an honest `xdm.*` key exists, so a key
    of classes is the refusal it is on a dataset the repository models."""
    doc = _corr(["xdm.event.type", "xdm.alert.severity"],
                "datamodel dataset = vendor_fw_threat_raw\n"
                "| comp count() as n by xdm.event.type, xdm.alert.severity\n")
    assert len(lint_correlation.suppression_problems(doc, _UNMODELLED)) == 1
    assert not [n for n in lint_correlation.suppression_notices(doc, _UNMODELLED)
                if "not evaluable" in n]


def test_a41_keeps_the_notice_for_a_raw_read_and_says_why():
    """The raw read of a dataset nothing models keeps the notice, which now says the rule reads
    it raw; reading the same dataset through `datamodel` is what makes it judgeable."""
    doc = _corr(["actor", "source_ip"], _RAW_Q)
    notices = lint_correlation.suppression_notices(doc, _UNMODELLED)
    assert len(notices) == 1 and "reads it as a raw `dataset`, not through `datamodel`" in notices[0]
    joined = _corr(["actor", "source_ip"],
                   "dataset = management_auditing\n"
                   "| join type=inner (datamodel dataset = vendor_fw_threat_raw "
                   "| fields xdm.source.ipv4 as source_ip) as p p.source_ip = source_ip\n"
                   "| alter actor = to_string(user_name)\n"
                   "| comp count() as n by actor, source_ip\n")
    assert lint_correlation._a41_unjudgeable_dataset(joined, _UNMODELLED) is None


def test_a41_without_the_modelled_map_still_refuses():
    """The parameter is optional so the function stays callable on a document alone, and a
    caller that forgets it must get the old strict behaviour rather than a silent pass."""
    doc = _corr(["actor", "source_ip"], _RAW_Q)
    assert len(lint_correlation.suppression_problems(doc, None)) == 1


def test_a_rule_joining_a_modelled_dataset_is_still_judged():
    """Only when EVERY dataset read is unmodelled. One modelled dataset means a vocabulary is
    available, so the rule is judged normally."""
    q = "dataset in (management_auditing, acme_fw_raw)\n| comp count() as n by severity"
    doc = _corr(["severity"], q)
    assert len(lint_correlation.suppression_problems(doc, _UNMODELLED)) == 1


def test_a_key_of_only_classes_is_caught_at_any_arity():
    """Arity is not the safety property. Four classes is a class mute wearing four hats, and
    a rule counting fields would pass this."""
    p = lint_correlation.suppression_problems(
        _corr(["xdm.target.port", "xdm.network.ip_protocol",
               "xdm.event.type", "xdm.alert.severity"]))
    assert any("names NO entity" in x for x in p)


def test_a_single_non_identifier_field_is_caught():
    p = lint_correlation.suppression_problems(_corr(["xdm.source.user.username"]))
    assert any("is the single field" in x and "not an" in x for x in p)


def test_a_single_unique_identifier_asks_for_a_justification():
    """Legitimate, but only the modelling rule says whether this id is per-event, per-object
    or the log TYPE id, and the same field name is all three across sources."""
    p = lint_correlation.suppression_problems(_corr(["xdm.event.id"]))
    assert any("Read the modelling rule" in x for x in p)


def test_a_justified_single_identifier_passes():
    q = "// Suppression: the object id, per-object on this snapshot feed, so this de-dups.\n| fields xdm.event.id"
    assert lint_correlation.suppression_problems(_corr(["xdm.event.id"], q)) == []


def test_an_entity_plus_a_class_passes():
    assert lint_correlation.suppression_problems(
        _corr(["xdm.source.user.username", "xdm.source.ipv4", "xdm.event.outcome"])) == []


def test_a_comp_alias_resolves_to_the_entity_it_was_built_from():
    """`actor` built from a username IS the entity. Reading only the name calls it a class and
    refuses correct content, and a gate that does that gets switched off."""
    q = ('| alter actor = coalesce(xdm.source.user.username, "UNATTRIBUTED")\n'
         "| comp count() as n by actor, xdm.target.ipv4")
    p = lint_correlation.suppression_problems(_corr(["actor", "xdm.target.ipv4"], q))
    assert p == [], p


def test_an_alias_built_from_a_class_is_still_a_class():
    q = "| alter kind = xdm.event.type\n| comp count() as n by kind"
    assert any("names NO entity" in x
               for x in lint_correlation.suppression_problems(_corr(["kind"], q)))


def test_suppression_disabled_is_not_audited():
    assert lint_correlation.suppression_problems(
        _corr(["xdm.event.type"], enabled=False)) == []


@pytest.mark.parametrize("sup", ["xdm.source.ipv4|xdm.target.user.username",
                                 "xdm.source.ipv4, xdm.target.user.username"])
def test_the_string_serialisations_are_split_not_read_as_one_field(sup):
    """One string serialisation ships: every multi-field key in the merged upstream correlations
    joins its fields with `|`. No comma form ships anywhere this bundle has read, but the linter
    splits a comma too, so a key written that way is judged on its fields here and asked for a
    `|` by WARN-CORR-SUPPRESSION-COMMA. A checker that reads the pipe form as one field reports a
    two-field key as a single-field defect."""
    assert lint_correlation.suppression_problems(_corr(sup)) == []


# --- the suppression key's form, and the keys a tenant export carries --------------------------
#
# A tenant export writes `suppression_fields` as a LIST and carries action, alert_domain,
# alert_type, is_enabled and timezone; a rule here carries what the export carries. The merged
# upstream correlations write the key as ONE `|`-joined string. Both forms are read alike and
# neither is refused. demisto/content CI's ST110 rejects the export's keys and a list; the owner
# decided on 2026-10-22 to keep them (tenant behaviour wins), so no finding here moves on them.

_KEYED_Q = ("datamodel dataset = x\n"
            "| comp count() as n by xdm.source.user.username, xdm.source.host.hostname\n")

_TENANT_EXPORT_KEYS = ("action", "alert_domain", "alert_type", "is_enabled", "timezone",
                       "lookup_mapping")


def _keyed(**extra):
    doc = {"name": "r", "xql_query": _KEYED_Q, "suppression_enabled": True,
           "suppression_fields": ["xdm.source.user.username"]}
    doc.update(extra)
    return doc


def _findings(doc):
    channel = []
    return (lint_correlation.correlation_problems(doc, {}),
            lint_correlation.correlation_warnings(doc, {}),
            lint_correlation.suppression_notices(doc, {}, channel), channel,
            lint_correlation.shape_notices(doc, {}))


@pytest.mark.parametrize("key", _TENANT_EXPORT_KEYS)
@pytest.mark.parametrize("value", ["ALERTS", "DOMAIN_POSTURE", "UTC", True, False, None, []])
def test_every_key_a_tenant_export_carries_changes_no_finding(key, value):
    """0.9.0 refused each of these for the store, at any value. The owner ruled on 2026-10-22
    that tenant behaviour wins, so carrying one, at any value, moves no problem, warning or
    notice."""
    assert _findings(_keyed(**{key: value})) == _findings(_keyed())


def test_a_tenant_export_skeleton_lints_as_the_same_rule_without_its_keys(tmp_path, monkeypatch,
                                                                          capsys):
    """The whole export shape at once, through the command line: every key it carries, a list
    key and `is_enabled` present."""
    export = _keyed(action="ALERTS", alert_domain="DOMAIN_SECURITY", alert_type=None,
                    is_enabled=True, timezone="UTC", lookup_mapping=[],
                    suppression_fields=["xdm.source.user.username", "xdm.source.host.hostname"])
    bare = {k: v for k, v in export.items() if k not in _TENANT_EXPORT_KEYS}
    assert _run_cli(tmp_path, monkeypatch, capsys, export) == \
        _run_cli(tmp_path, monkeypatch, capsys, bare)


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("as_list,as_text", [
    (["xdm.source.user.username"], "xdm.source.user.username"),
    (["xdm.source.user.username", "xdm.source.host.hostname"],
     "xdm.source.user.username|xdm.source.host.hostname"),
    (["xdm.source.user.username", "nonexistent"], "xdm.source.user.username|nonexistent"),
    (["xdm.event.type"], "xdm.event.type"),
], ids=["one-entity", "two-entities", "not-emitted", "class-only"])
def test_a_list_and_a_pipe_joined_key_are_judged_alike(as_list, as_text, enabled):
    """Both forms are accepted: the list a tenant export writes, which a rule here carries, and
    the one `|`-joined string the merged upstream correlations write. Every problem and notice is
    the same for both. The warnings differ only where suppression is off, where a STRING key is
    warned (WARN-CORR-SUPPRESSION-OFF-FIELDS) and a list never is."""
    as_l = _findings(_keyed(suppression_enabled=enabled, suppression_fields=as_list))
    as_t = _findings(_keyed(suppression_enabled=enabled, suppression_fields=as_text))
    assert as_l[0] == as_t[0] and as_l[2:] == as_t[2:]
    if enabled:
        assert as_l[1] == as_t[1]


_ODD_KEYS = [5, True, 1.5, {"a": 1}, [None, "xdm.source.user.username"],
             [5, "xdm.source.user.username"], ["", "  "]]


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("sup", _ODD_KEYS, ids=repr)
def test_a_scalar_or_a_list_holding_a_non_name_is_never_crashed_on(sup, enabled):
    """A scalar key, or a list holding a null, crashed the A22 check and the A41 reader with
    suppression on, and the pack-building gate imports correlation_problems. Every entry point
    the CLI calls reads the key through one normaliser now, which keeps string field names only,
    so nothing that is not a name is reported as a field the query does not emit."""
    problems, *_ = _findings(_keyed(suppression_enabled=enabled, suppression_fields=sup))
    assert not any("WILL NOT RUN" in p for p in problems), problems


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("sup", [5, True, 1.5, {"a": 1}], ids=repr)
def test_a_key_that_is_neither_a_list_nor_a_string_is_warned_never_refused(sup, enabled):
    """0.9.0 refused it under the code that refused a list; 0.9.1 retired that code, and nothing
    else reads such a key as anything but no key at all. So it is warned, at either suppression state, and still
    never refused, because what the platform does with one is not established."""
    doc = _keyed(suppression_enabled=enabled, suppression_fields=sup)
    hits = [w for w in lint_correlation.correlation_warnings(doc)
            if w.startswith("WARN-CORR-SUPPRESSION-NOT-A-KEY")]
    assert len(hits) == 1 and "names no field" in hits[0] and "REASONED" in hits[0], hits
    assert not [p for p in lint_correlation.correlation_problems(doc)
                if "SUPPRESSION" in p.split(":")[0]]


@pytest.mark.parametrize("sup", [["xdm.source.user.username"], [], [None, "x"],
                                 "xdm.source.user.username", "", None], ids=repr)
def test_a_list_a_string_or_a_null_key_is_not_warned_as_not_a_key(sup):
    for enabled in (True, False):
        doc = _keyed(suppression_enabled=enabled, suppression_fields=sup)
        assert not [w for w in lint_correlation.correlation_warnings(doc)
                    if w.startswith("WARN-CORR-SUPPRESSION-NOT-A-KEY")], (sup, enabled)
    absent = {k: v for k, v in _keyed().items() if k != "suppression_fields"}
    assert not [w for w in lint_correlation.correlation_warnings(absent)
                if w.startswith("WARN-CORR-SUPPRESSION-NOT-A-KEY")]


def test_a_list_key_names_only_its_string_items_to_every_other_check():
    """The fields a list names are judged, so a list naming a field the query never emits is
    refused for that, and a null beside it is not reported as a field."""
    problems = lint_correlation.correlation_problems(
        _keyed(suppression_fields=[None, "xdm.source.user.username", "nonexistent"]))
    hits = [p for p in problems if "WILL NOT RUN" in p]
    assert len(hits) == 1 and "nonexistent" in hits[0] and "None" not in hits[0], problems


# --- WARN-CORR-SUPPRESSION-OFF-FIELDS: a string key beside suppression that is off -------------

def _off(**extra):
    doc = _keyed(suppression_enabled=False)
    doc.update(extra)
    return doc


@pytest.mark.parametrize("doc", [
    _off(suppression_fields="xdm.source.user.username"),
    _off(suppression_fields=""),
    _off(suppression_fields="xdm.source.ipv4, xdm.target.user.username"),
    {k: v for k, v in _keyed(suppression_fields="xdm.source.user.username").items()
     if k != "suppression_enabled"},
], ids=["string", "empty-string", "comma-string", "enabled-absent"])
def test_a_string_key_beside_suppression_off_is_warned(doc):
    """A key on a rule that does not suppress reads as one that does, and the form for
    suppression off is the empty list (references/suppression.md). Measured before 0.9.0: no
    correlation in the pack repository or upstream has this shape, so a warning, not a refusal.
    The comma warning stands down where this fires, because its fix keeps the key."""
    warned = lint_correlation.correlation_warnings(doc)
    hits = [w for w in warned if w.startswith("WARN-CORR-SUPPRESSION-OFF-FIELDS")]
    assert len(hits) == 1 and "Fix: suppression_fields: []" in hits[0], warned
    assert not [w for w in warned if w.startswith("WARN-CORR-SUPPRESSION-COMMA")]
    assert not [p for p in lint_correlation.correlation_problems(doc)
                if "SUPPRESSION" in p.split(":")[0]]
    state = "absent" if "suppression_enabled" not in doc else "false"
    assert f"suppression_enabled is {state} " in hits[0]


@pytest.mark.parametrize("doc", [
    _keyed(),
    _keyed(suppression_fields="xdm.source.user.username"),
    _off(suppression_fields=[]),
    _off(suppression_fields=None),
    _off(suppression_fields=["xdm.source.user.username"]),
], ids=["list-on", "string-on", "empty-list-off", "null-off", "list-off"])
def test_a_list_a_null_or_a_key_on_is_not_warned_as_an_off_key(doc):
    """A list is the form the tenant exports and is never second-guessed here, and null is read as
    no key at all. Neither is refused either."""
    assert not [w for w in lint_correlation.correlation_warnings(doc)
                if w.startswith("WARN-CORR-SUPPRESSION-OFF-FIELDS")]
    assert not [p for p in lint_correlation.correlation_problems(doc)
                if "SUPPRESSION" in p.split(":")[0]]


@pytest.mark.parametrize("sup", ["xdm.source.ipv4, xdm.target.user.username",
                                 "xdm.source.ipv4,xdm.target.user.username|xdm.event.type"])
def test_a_comma_separated_key_is_warned_never_refused(sup):
    """What the platform does with a comma is not established, so it does not refuse. It is not
    silent, because this linter's own split would otherwise make the form look clean while
    upstream writes `|` and nothing else."""
    doc = _keyed(suppression_fields=sup)
    warned = [w for w in lint_correlation.correlation_warnings(doc)
              if w.startswith("WARN-CORR-SUPPRESSION-COMMA")]
    fields = [s.strip() for s in re.split(r"[|,]", sup)]
    assert len(warned) == 1 and f'suppression_fields: "{"|".join(fields)}"' in warned[0]
    assert "or the same fields as a list" in warned[0]
    assert not [p for p in lint_correlation.correlation_problems(doc)
                if "SUPPRESSION" in p.split(":")[0]]


@pytest.mark.parametrize("sup", ["xdm.source.ipv4|xdm.target.user.username",
                                 ["xdm.source.ipv4", "xdm.target.user.username"]])
def test_a_pipe_joined_or_a_list_key_is_not_warned(sup):
    doc = _keyed(suppression_fields=sup)
    assert not [w for w in lint_correlation.correlation_warnings(doc)
                if w.startswith("WARN-CORR-SUPPRESSION-COMMA")]


def test_the_new_check_reaches_the_gate_through_correlation_problems():
    """preflight imports these predicates rather than copying them, so this asserts the wiring
    rather than trusting it."""
    out = lint_correlation.correlation_problems(
        _corr(["xdm.event.type"]), modelled={})
    assert any("names NO entity" in x for x in out)


@pytest.mark.parametrize("text,is_claim", [
    ("corroborated by external rule sets", True),
    ("vendor rule sets published for this CVE", True),
    ("widely carried in public rule sets", True),
    ("the modelling rule sets it from the audit record", False),
    ("the parsing rule sets _time", False),
    ("the correlation rule sets a category", False),
])
def test_rule_sets_as_a_verb_is_not_a_corroboration_claim(text, is_claim):
    """`rule set` has two readings and the pattern could only see one. As a plural NOUN it is a
    claim of external support; as a VERB it CITES an artefact in this pack, which is the
    strongest provenance a rule can have -- and that was being flagged as an unsupported claim.

    Same shape as the DISCLAIMER defect: a check that punishes correct English teaches authors to
    write worse comments to clear the gate. Verified against the corpus at the time of the fix:
    8 lines contain "rule set(s)", all 8 are the noun reading, and none changed verdict."""
    got = bool(re.search(lint_correlation.CORROBORATION_CLAIM, text, re.I))
    assert got is is_claim, f"{text!r} matched={got}, expected {is_claim}"


# --- A47, the alert-field mapping ----------------------------------------------------
#
# `alert_fields` is the THIRD key that names a field from outside the query, after
# `suppression_fields` and `user_defined_category`, and the only one nothing ever checked.
# 105 of the 107 shipped correlations left it empty under `mapping_strategy: AUTO`, where the
# block is never read at all. The reason that is a defect rather than a default: the auto-map is
# IPv4-only and has no DNS, causality or agent-id entry, so the Domain, Causality, AGENT_ID and
# IPv6 grouping artifacts cannot populate without a declaration.
#
# The COMPLIANCE fixtures come first, deliberately. Correlation design learned that from the
# corroboration check, which flagged a rule for disclaiming the very thing it was accused of
# claiming: a gate written against a violation and never against honest compliance teaches
# authors to say less.

A47_MODELLED = {"a47_raw": {"xdm.source.user.username", "xdm.source.host.hostname",
                            "xdm.source.process.command_line",
                            "xdm.source.process.executable.path"}}
A47_QUERY = ("datamodel dataset = a47_raw\n"
             "| fields xdm.source.user.username, xdm.source.host.hostname,\n"
             "         xdm.source.process.command_line, xdm.source.process.executable.path\n")


def _a47(strategy="CUSTOM", fields=None, query=A47_QUERY):
    return {"name": "r", "mapping_strategy": strategy, "xql_query": query,
            "alert_fields": {} if fields is None else fields}


FULL_MAP = {"actor_effective_username": "xdm.source.user.username",
            "agent_hostname": "xdm.source.host.hostname"}


def test_a_rule_declaring_every_artifact_its_source_can_fill_is_silent():
    """The honest-compliance fixture, written first. This is the shape SamplePack already
    ships, and the whole estate audit returns zero findings against it."""
    assert not lint_correlation.alert_mapping_problems(_a47(fields=FULL_MAP), A47_MODELLED)


def test_no_artifact_is_demanded_of_a_source_that_cannot_fill_it():
    """The load-bearing negative, and the reason A47 is a check rather than a paragraph.

    This source models no process, file or actor SHA256, and most sources here never will: they
    are network appliances, APIs and cloud services. A universal demand would be unsatisfiable on
    the estate it governs, so the obligation is conditional on `model_assignments()` and silence
    here is the property being tested, not the absence of a test."""
    problems = lint_correlation.alert_mapping_problems(_a47(fields=FULL_MAP), A47_MODELLED)
    assert not any(a in p for p in problems for a in ("Process", "File", "Actor"))


def test_auto_is_reported_even_when_alert_fields_is_populated():
    """The worse half of the AUTO case: the author believes they have mapped something."""
    problems = lint_correlation.alert_mapping_problems(
        _a47(strategy="AUTO", fields=FULL_MAP), A47_MODELLED)
    assert any("INERT" in p for p in problems)


def test_custom_with_an_empty_map_is_caught():
    problems = lint_correlation.alert_mapping_problems(_a47(), A47_MODELLED)
    assert any("declares a mapping and maps nothing" in p for p in problems)


def test_a_mapped_value_the_query_does_not_emit_is_caught():
    """Pure A22. The column lands empty and the rule looks healthy."""
    problems = lint_correlation.alert_mapping_problems(_a47(fields={
        "actor_effective_username": "xdm.source.user.username",
        "agent_hostname": "xdm.source.host.fqdn"}), A47_MODELLED)
    assert any("does not\nemit" in p or "does not emit" in p for p in problems)


def test_a_fillable_artifact_the_query_omits_is_caught():
    problems = lint_correlation.alert_mapping_problems(_a47(
        fields={"agent_hostname": "xdm.source.host.hostname"},
        query="datamodel dataset = a47_raw\n| fields xdm.source.host.hostname\n"), A47_MODELLED)
    assert any("USER grouping artifact" in p and "emits none" in p for p in problems)


def test_a_partial_cmd_map_is_flagged_and_a_complete_one_is_never_demanded():
    """Cmd groups only when all three of its fields are mapped and non-empty, and the column for
    Initiated By is not confirmed. So the check must never ASK for Cmd -- that would request the
    partial map the platform does not group on -- and must say so once an author has started one.

    0.11.0: `actor_process_image_name` landed on the issue beside the other two (OBSERVED on one
    pack), so the message names it as the likely third column instead of calling the column
    unpinned, and still says that whether it fills Initiated By has not been observed."""
    silent = lint_correlation.alert_mapping_problems(_a47(fields=FULL_MAP), A47_MODELLED)
    assert not any("Cmd" in p for p in silent)
    started = dict(FULL_MAP, actor_process_command_line="xdm.source.process.command_line")
    problems = lint_correlation.alert_mapping_problems(_a47(fields=started), A47_MODELLED)
    cmd = [p for p in problems if "Cmd artifact is partially mapped" in p]
    assert len(cmd) == 1 and "NOT CONFIRMED" in cmd[0] and "NOT PINNED" not in cmd[0]
    assert "Map 'actor_process_image_name' beside the other two" in cmd[0]
    assert "has not been observed" in cmd[0]
    full = dict(started, actor_process_image_path="xdm.source.process.executable.path",
                actor_process_image_name="xdm.source.process.executable.filename")
    done = [p for p in lint_correlation.alert_mapping_problems(_a47(fields=full), A47_MODELLED)
            if "Cmd artifact" in p]
    assert len(done) == 1 and "Map 'actor_process_image_name'" not in done[0]
    assert "has not been observed" in done[0]


# --- 0.11.0: a projection wildcard no longer switches the emit check off ------------------------
#
# The pack-building session reproduced it on 2026-10-31 by mutant: a shipped rule with one
# `alert_fields` value renamed to a column its query never emits linted CLEAN with `xdm.*` closing
# its final `| fields`, and drew the notice with the wildcard removed. The card prescribes ending
# with `xdm.*`, so the check was off for exactly the prescribed shape. Each pair below is the same
# rule with and without the wildcard, and both halves must agree.

_MIRROR_FIELDS = ("datamodel dataset = a47_raw\n"
                  "| alter mirror_severity = if(xdm.alert.severity = \"High\", \"High\", \"Medium\")\n"
                  "| fields mirror_severity, xdm.source.user.username, xdm.source.host.hostname")


@pytest.mark.parametrize("tail", ["\n", ", xdm.*\n"])
def test_a_mapped_column_the_query_never_emits_is_caught_with_and_without_a_wildcard(tail):
    mutant = dict(FULL_MAP, alert_severity_text="mirror_severity_text")
    problems = lint_correlation.alert_mapping_problems(
        _a47(fields=mutant, query=_MIRROR_FIELDS + tail), A47_MODELLED)
    hit = [p for p in problems if "does not emit" in p]
    assert len(hit) == 1 and "'mirror_severity_text'" in hit[0], problems


@pytest.mark.parametrize("tail", ["\n", ", xdm.*\n"])
def test_the_unmutated_rule_is_silent_with_and_without_a_wildcard(tail):
    fine = dict(FULL_MAP, alert_severity_text="mirror_severity")
    problems = lint_correlation.alert_mapping_problems(
        _a47(fields=fine, query=_MIRROR_FIELDS + tail), A47_MODELLED)
    assert not [p for p in problems if "does not emit" in p], problems


def test_a_wildcard_still_open_over_the_source_covers_the_path_it_returns():
    """Judged per value: an `xdm.*` path the projection does not name, under a wildcard still
    open over the datamodel row, may be emitted, so it is not reported; a plain name beside it
    is. Before 0.11.0 the wildcard silenced both."""
    q = "datamodel dataset = a47_raw\n| fields xdm.source.host.hostname, xdm.*\n"
    problems = lint_correlation.alert_mapping_coverage_problems(_a47(
        fields={"actor_effective_username": "xdm.source.user.username",
                "agent_hostname": "xdm.source.host.hostname",
                "action_remote_port": "remote_port_text"}, query=q), A47_MODELLED)
    hit = [p for p in problems if "does not emit" in p]
    assert len(hit) == 1 and "remote_port_text" in hit[0]
    assert "xdm.source.user.username" not in hit[0]
    assert "returns only names under its own prefix" in hit[0]
    # The USER artifact is now judged by what the wildcard returns, not skipped.
    assert not [p for p in problems if "USER grouping artifact" in p], problems


def test_after_a_comp_a_wildcard_returns_no_path_the_comp_dropped():
    """After a comp the row holds only its keys and aliases, so `xdm.*` there covers nothing
    else: a path the comp did not keep is reported, wildcard or not."""
    q = ("datamodel dataset = a47_raw\n"
         "| comp count() as n by xdm.source.host.hostname\n"
         "| fields xdm.source.host.hostname, n, xdm.*\n")
    problems = lint_correlation.alert_mapping_coverage_problems(_a47(
        fields={"agent_hostname": "xdm.source.host.hostname",
                "actor_effective_username": "xdm.source.user.username"}, query=q), A47_MODELLED)
    hit = [p for p in problems if "does not emit" in p]
    assert len(hit) == 1 and "'xdm.source.user.username'" in hit[0], problems


# 0.11.0 review (F8, F13): under a wildcard still open over the source, an `xdm.*` value in
# `alert_fields` was taken as returned whatever it named, so a misspelt path linted silent and
# landed empty while the card said a closing `xdm.*` hid nothing. With the caller's map covering
# every dataset read, the map's existence fact decides, as it does for `user_defined_category`.

_GLOB_Q = ("datamodel dataset = a47_raw\n"
           "| fields xdm.source.user.username, xdm.source.host.hostname, xdm.*\n")
_TYPO = dict(FULL_MAP, action_file_name="xdm.target.file.filenme")
_TYPO_MODELLED = {"a47_raw": A47_MODELLED["a47_raw"] | {"xdm.target.file.filename"}}


def test_an_xdm_typo_under_an_open_wildcard_is_caught_given_the_map():
    problems = lint_correlation.alert_mapping_coverage_problems(
        _a47(fields=_TYPO, query=_GLOB_Q), _TYPO_MODELLED)
    hit = [p for p in problems if "does not emit" in p]
    assert len(hit) == 1 and "'xdm.target.file.filenme'" in hit[0], problems
    assert "no modelling rule for ['a47_raw'] assigns it" in hit[0]
    # The Fix is chosen per reason (second review, F2): naming a path the map rules out in
    # `| fields` silences the check and still fills nothing, so it is never the remedy here.
    assert ("Fix: map a path the modelling rule for ['a47_raw'] assigns (check the spelling); "
            "naming this one in `| fields` does not fill it.") in hit[0]
    assert "name it in the final `| fields`" not in hit[0]
    # The right spelling, which the model assigns, is returned by the wildcard: silent.
    fine = dict(FULL_MAP, action_file_name="xdm.target.file.filename")
    assert not [p for p in lint_correlation.alert_mapping_coverage_problems(
        _a47(fields=fine, query=_GLOB_Q), _TYPO_MODELLED) if "does not emit" in p]


@pytest.mark.parametrize("modelled", [
    None,                                         # no map: where the check stops
    {"other_raw": {"xdm.source.ipv4"}},           # the dataset read is not in it (unmodelled or
                                                  # modelled only by the platform)
    {"a47_raw": set()},                           # an empty set is the map's parser failing
])
def test_without_the_map_s_existence_fact_an_xdm_name_under_the_wildcard_is_taken_as_returned(
        modelled):
    problems = lint_correlation.alert_mapping_coverage_problems(
        _a47(fields=_TYPO, query=_GLOB_Q), modelled)
    assert not [p for p in problems if "does not emit" in p], problems


# The guard in `_model_rules_out`, pinned case by case (second review, F1). Each is silent on the
# shipped code and refused by one mutant of it: "every dataset read is mapped" loosened to "any",
# "some dataset assigns it" tightened to "every", and the `xdm.` prefix guard dropped.

_PORT_MAP = {"a47_raw": A47_MODELLED["a47_raw"], "b47_raw": A47_MODELLED["a47_raw"] | {
    "xdm.target.port"}}


@pytest.mark.parametrize("query", [
    "datamodel dataset in (a47_raw, other_raw)\n"
    "| fields xdm.source.user.username, xdm.source.host.hostname, xdm.*\n",
    "datamodel dataset = a47_raw\n| union (datamodel dataset = other_raw)\n"
    "| fields xdm.source.user.username, xdm.source.host.hostname, xdm.*\n",
])
def test_a_read_mixing_a_mapped_dataset_with_one_the_map_lacks_stays_unknown(query):
    """`other_raw` is absent from the map (unmodelled, or modelled only by the platform), so a
    path no mapped dataset assigns may still come from it."""
    doc = _a47(fields=dict(FULL_MAP, action_remote_port="xdm.target.port"), query=query)
    problems = lint_correlation.alert_mapping_coverage_problems(
        doc, {"a47_raw": A47_MODELLED["a47_raw"]})
    assert not [p for p in problems if "does not emit" in p], problems


def test_a_path_one_of_two_modelled_datasets_assigns_is_returned():
    q = ("datamodel dataset in (a47_raw, b47_raw)\n"
         "| fields xdm.source.user.username, xdm.source.host.hostname, xdm.*\n")
    doc = _a47(fields=dict(FULL_MAP, action_remote_port="xdm.target.port"), query=q)
    problems = lint_correlation.alert_mapping_coverage_problems(doc, _PORT_MAP)
    assert not [p for p in problems if "does not emit" in p], problems


def test_a_raw_column_under_a_bare_wildcard_is_not_a_data_model_question():
    q = ("datamodel dataset = a47_raw\n"
         "| fields xdm.source.user.username, xdm.source.host.hostname, *\n")
    doc = _a47(fields=dict(FULL_MAP, action_remote_port="dst_port"), query=q)
    problems = lint_correlation.alert_mapping_coverage_problems(doc, A47_MODELLED)
    assert not [p for p in problems if "does not emit" in p], problems


def test_the_same_xdm_typo_without_the_wildcard_is_caught_with_no_map():
    q = _GLOB_Q.replace(", xdm.*", "")
    problems = lint_correlation.alert_mapping_coverage_problems(_a47(fields=_TYPO, query=q), None)
    assert any("does not emit" in p and "filenme" in p for p in problems)


def test_after_a_comp_the_reason_is_the_comp_not_the_prefix():
    """F16: an `xdm.*` path under `xdm.*`'s own prefix is not returned after a comp, and the
    message says why, rather than blaming the prefix."""
    q = ("datamodel dataset = a47_raw\n| comp count() as n by xdm.source.host.hostname\n"
         "| fields xdm.source.host.hostname, n, xdm.*\n")
    hit = [p for p in lint_correlation.alert_mapping_coverage_problems(_a47(
        fields={"agent_hostname": "xdm.source.host.hostname",
                "action_remote_ip": "xdm.target.ipv4"}, query=q), None) if "does not emit" in p]
    assert len(hit) == 1 and "comes after a `comp`, or a projection" in hit[0]
    assert "returns only names under its own prefix" not in hit[0]


def test_an_unmapped_user_under_an_open_wildcard_is_offered_the_path_it_returns():
    """F15: with USER left unmapped on a rule ending `xdm.*`, the remedy names the path the
    wildcard returns instead of saying the output carries no account."""
    q = "datamodel dataset = a47_raw\n| fields xdm.source.host.hostname, xdm.*\n"
    problems = lint_correlation.alert_mapping_coverage_problems(_a47(
        fields={"agent_hostname": "xdm.source.host.hostname"}, query=q), A47_MODELLED)
    user = [p for p in problems if "USER grouping artifact" in p]
    assert len(user) == 1, problems
    assert "-> 'xdm.source.user.username', which already carries the account" in user[0]
    assert "no column of its output carries an account" not in user[0]


def test_an_unmapped_ip_under_an_open_wildcard_is_offered_the_path_it_returns():
    q = "datamodel dataset = ip_raw\n| fields xdm.source.host.hostname, xdm.*\n"
    doc = _a47(fields={"agent_hostname": "xdm.source.host.hostname"}, query=q)
    problems = lint_correlation.alert_mapping_coverage_problems(
        doc, {"ip_raw": {"xdm.source.host.hostname", "xdm.target.ipv4", "xdm.source.ipv4"}})
    ip = [p for p in problems if "IP grouping artifact" in p]
    assert len(ip) == 1 and "although this query emits" in ip[0], problems
    assert "xdm.source.ipv4" in ip[0] and "emits no column this check can trace" not in ip[0]


def test_the_ip_array_note_is_scoped_to_the_probe_s_ipv6_results():
    """F3, F8 of the second review: the note sits on IPv4 candidates, and the probe's list
    results were IPv6; for IPv4 lists nothing is established."""
    q = ("datamodel dataset = ip_raw\n"
         "| comp values(xdm.source.ipv4) as ips by xdm.source.host.hostname\n"
         "| fields xdm.source.host.hostname, ips\n")
    doc = _a47(fields={"agent_hostname": "xdm.source.host.hostname"}, query=q)
    ip = [p for p in lint_correlation.alert_mapping_coverage_problems(
        doc, {"ip_raw": {"xdm.source.host.hostname", "xdm.target.ipv4", "xdm.source.ipv4"}})
        if "IP grouping artifact" in p]
    assert len(ip) == 1 and "ips (" in ip[0], ip
    assert ("on IPv6, in one probe, a list of one grouped like a scalar and a shared address "
            "after the first element did not group (OBSERVED), and for IPv4 lists nothing is "
            "established") in ip[0]


def test_a_wildcard_no_longer_hides_the_user_artifact_from_the_lineage_check():
    """`bounded` reached the USER and IP readers as False whenever a wildcard closed the
    projection, so both fell back to the literal path test. Mapped to a column carrying no
    identity, under a wildcard, the USER artifact is now judged by lineage, as without one."""
    for tail in ("\n", ", xdm.*\n"):
        q = ("datamodel dataset = a47_raw\n| alter n = 1\n"
             "| fields xdm.source.user.username, xdm.source.host.hostname, n" + tail)
        problems = lint_correlation.alert_mapping_coverage_problems(_a47(
            fields={"actor_effective_username": "n",
                    "agent_hostname": "xdm.source.host.hostname"}, query=q), A47_MODELLED)
        assert any("USER grouping artifact" in p and "carries no user identity" in p
                   for p in problems), (tail, problems)


# --- A41, the rollup exemption and why it takes BOTH conditions -----------------------

ROLLUP_Q = """
datamodel dataset = x_raw
| filter xdm.alert.severity in ("High")
| comp count_distinct(xdm.source.host.device_id) as devices,
        count_distinct(xdm.source.user.username) as users
    by xdm.target.application.name, xdm.source.host.os_family, xdm.event.type
| fields xdm.target.application.name, xdm.source.host.os_family, xdm.event.type, devices
"""

ROLLUP_KEY = ["xdm.target.application.name", "xdm.source.host.os_family", "xdm.event.type"]


def _rollup(key=None, cron="17 */6 * * *", duration="1 hours", query=ROLLUP_Q):
    return {"xql_query": query, "crontab": cron, "suppression_duration": duration,
            "suppression_enabled": True,
            "suppression_fields": list(ROLLUP_KEY if key is None else key)}


def test_a_rollup_that_counts_every_entity_is_exempt():
    """The contradiction this closes. `references/suppression.md`'s Aggregate archetype tells an
    author to key on the dimensions the rule does NOT count. A rollup that counts every entity
    dimension it reads -- "47 devices affected" rather than "device X", which is the point of a
    summary -- has nothing ENTITY_SHAPED accepts left, so the page prescribed a shape this check
    refused. Four tenant-verified rules sat in that contradiction."""
    assert lint_correlation._a41_rollup_is_inert(_rollup()) is True


def test_a_key_narrower_than_its_group_is_not_exempt():
    """The first half of the conjunction, and the reason duration alone is not enough. A key
    short of its group merges two DIFFERENT groups -- the same finding on two platforms -- and
    reports whichever the run emitted first. The mute lapsing early does not save it, because the
    merge happens inside one run."""
    narrow = ["xdm.target.application.name", "xdm.source.host.os_family"]
    assert lint_correlation._a41_rollup_is_inert(_rollup(key=narrow)) is False


def test_a_mute_that_outlives_the_schedule_is_not_exempt():
    """The second half, and the reason the rollup shape alone is not enough. Key equal to the
    group with a 24-hour duration on a six-hourly schedule is a class mute that spans four runs."""
    assert lint_correlation._a41_rollup_is_inert(_rollup(duration="24 hours")) is False
    assert lint_correlation._a41_rollup_is_inert(_rollup(duration="6 hours")) is False, (
        "equal is not shorter: a duration matching the period puts the next run on the edge of "
        "its own mute"
    )


@pytest.mark.parametrize("cron", ["0 3 * * *", "*/30 * * * *", "0 */6 * * 1", "", "@daily"])
def test_an_unreadable_schedule_is_not_exempt(cron):
    """FAILS CLOSED, deliberately. A cron this cannot parse has an unknown period, and an unknown
    period is not a safe one -- guessing restores exactly the class mute A41 exists to refuse."""
    assert lint_correlation._a41_rollup_is_inert(_rollup(cron=cron)) is False


def test_a_rule_with_no_comp_is_not_exempt():
    """The exemption is about ROLLUPS. A plain filter rule has no group for the key to equal, so
    there is nothing to establish inertness from."""
    plain = "datamodel dataset = x_raw\n| filter xdm.alert.severity in (\"High\")\n"
    assert lint_correlation._a41_rollup_is_inert(_rollup(query=plain)) is False


def test_the_final_comp_group_is_read_not_the_first():
    """A two-stage rollup groups by the device first and by the thing a responder owns second,
    and it is the SECOND that the emitted rows and therefore the key are keyed to. Reading the
    first stage makes a correct key look like it names a field the comp does not emit -- which is
    the mistake that made this rule look broken when it was read by hand."""
    two_stage = """
datamodel dataset = x_raw
| comp count_distinct(xdm.alert.name) as kinds
    by xdm.source.host.device_id, xdm.target.application.name
| filter kinds > 1
| comp count() as devices
    by xdm.target.application.name, xdm.source.host.os_family, xdm.event.type
| fields xdm.target.application.name
"""
    assert lint_correlation.final_comp_group(two_stage) == [
        "xdm.target.application.name", "xdm.source.host.os_family", "xdm.event.type"]
    assert lint_correlation._a41_rollup_is_inert(_rollup(query=two_stage)) is True


def test_the_defect_a41_was_written_for_is_still_refused():
    """NOT a general relaxation. A41 caught a real defect the day it was reported: a single-field
    device key that would have muted every other finding on that handset. That rule is not a
    rollup, its key is not its group, and nothing here reaches it."""
    doc = {"xql_query": "datamodel dataset = x_raw\n| filter xdm.alert.severity in (\"High\")\n",
           "crontab": "17 */6 * * *", "suppression_duration": "1 hours",
           "suppression_enabled": True,
           "suppression_fields": ["xdm.source.host.os_family"]}
    assert lint_correlation._a41_rollup_is_inert(doc) is False


# --- ERR-CORR-OUTCOME-CONST: the 101704 that names nothing ----------------------------

OUTCOME_CONST_REFUSED = [
    '| filter xdm.event.type = "authentication" and xdm.event.outcome = XDM_CONST.OUTCOME_FAILED',
    "| filter xdm.event.outcome=XDM_CONST.OUTCOME_SUCCESS",
    "| filter xdm.event.outcome != XDM_CONST.OUTCOME_FAILED",
    "| filter XDM_CONST.OUTCOME_FAILED = xdm.event.outcome",
    # The other candidate boundary: the OUTCOME_* group against some other field.
    "| filter xdm.observer.action = XDM_CONST.OUTCOME_FAILED",
]

OUTCOME_CONST_ALLOWED = [
    # Both ship today in packs that install and run. A check that refused these would be the
    # wrong check, which is why the predicate is the union of the two candidate boundaries
    # rather than "any XDM_CONST in a correlation".
    '| filter xdm.target.resource.type = "tunnel.tunnel" and '
    "xdm.event.operation = XDM_CONST.OPERATION_TYPE_DELETE",
    "| filter xdm.event.operation = XDM_CONST.OPERATION_TYPE_CREATE",
    # The rendered string is the fix, so it must never be flagged.
    '| filter xdm.event.type = "authentication" and xdm.event.outcome = "FAILED"',
    # A symbol inside a comment never counted: one shipped rule carries exactly this shape.
    "//     xdm.event.outcome = XDM_CONST.OUTCOME_FAILED",
]


@pytest.mark.parametrize("query", OUTCOME_CONST_REFUSED)
def test_an_outcome_constant_comparison_is_named(query):
    """It fails the WHOLE pack install with an error that names no file and no field.

    Two packs were un-installable for this with no established cause until a bisect found it,
    and every offline check passed in the meantime -- this linter included.
    """
    assert lint_correlation.outcome_constant_comparisons(query), query
    problems = lint_correlation.correlation_problems({"xql_query": query})
    assert any("ERR-CORR-OUTCOME-CONST" in p for p in problems), problems


@pytest.mark.parametrize("query", OUTCOME_CONST_ALLOWED)
def test_a_working_constant_comparison_is_left_alone(query):
    """The general form does not hold, and a check built on it would refuse working content.

    `xdm.event.operation = XDM_CONST.OPERATION_TYPE_*` installs and runs on the tenant today.
    A check whose findings are wrong advice does not ship.
    """
    assert not lint_correlation.outcome_constant_comparisons(query), query
    problems = lint_correlation.correlation_problems({"xql_query": query})
    assert not any("ERR-CORR-OUTCOME-CONST" in p for p in problems), problems


# --- XQL column flow -----------------------------------------------------------------------------
#
# One reading of a query serves every predicate that needs its structure. The readers it replaced
# found the structure with separate patterns, and they disagreed: the last comp's group came back
# empty whenever `by` shared the comp's line, and as comment text when a comment followed it; a
# comp inside a join subquery was read as the rule's own group; a `|` inside a string ended a stage.
#
# The tests below pin the model, then the five readers that read it, then the half that keeps a
# check from giving wrong advice: shapes the readers must NOT start refusing. Every query is
# invented here; nothing reads a pack repository or another bundle.

LC = lint_correlation


@pytest.fixture
def fresh_flow_cache():
    """The flow is cached on the query text, so a test that changes how it is built must not
    leave its flows behind for the next test."""
    LC._column_flow_cached.cache_clear()
    yield
    LC._column_flow_cached.cache_clear()


def test_line_comments_are_blanked_but_offsets_and_lines_survive():
    q = 'dataset = x // trailing | comp count() as n\n| filter a = "http://h/p" // note\n'
    s = LC.strip_comments(q)
    assert len(s) == len(q) and s.count("\n") == q.count("\n")
    assert "trailing" not in s and "note" not in s
    assert '"http://h/p"' in s, "a // inside a string literal is not a comment"


def test_block_comments_are_blanked_across_lines():
    s = LC.strip_comments("dataset = x | filter /* a | b\n c */ a = 1")
    assert "|" not in s.split("filter", 1)[1] and s.count("\n") == 1


def test_a_pipe_inside_a_string_does_not_end_a_stage():
    fl = LC.column_flow('dataset = x | comp values(u) as us by h '
                        '| alter s = arraystring(us, " | ") | fields h, s')
    assert [s.stage.cmd for s in fl.steps] == ["dataset", "comp", "alter", "fields"]
    assert fl.emitted() == {"h", "s"}


def test_a_triple_quoted_string_holding_a_pipe_is_one_literal():
    fl = LC.column_flow('dataset = x | filter a = """x|y""" | fields a')
    assert fl.error is None
    assert [s.stage.cmd for s in fl.steps] == ["dataset", "filter", "fields"]


@pytest.mark.parametrize("q", [
    # XQL's documentation: a string in single double quotes processes no escapes, so this is
    # the complete literal \test\ -- and read with C-style escapes it swallows every stage after.
    'config timeframe = 10y | dataset = test_dataset | limit 1 | alter test = "\\test\\" '
    '| alter test_triple = """\\\\\\test\\\\""" | fields test, test_triple',
    'datamodel dataset = d | filter xdm.target.file.path contains "\\Temp\\" | fields xdm.x',
    'dataset = x | filter a = "q\\"|r" | fields a',
    'dataset = x | filter a = "never closes',
    'dataset = x | alter `never closes = 1',
    'dataset = x /* a block comment that never closes',
])
def test_a_query_the_model_can_read_two_ways_abstains(q):
    """The one lexical question shipped content answers both ways. A backslash before a double
    quote is an escaped quote in some shipped XQL and a complete literal by the documentation,
    so the model does not pick: it abstains, and every reader answers as it did before."""
    fl = LC.column_flow(q)
    assert fl.error and "ambiguous" in fl.error
    assert fl.final.has("anything") is None


def test_a_comp_resets_the_row_to_its_keys_and_aliases():
    fl = LC.column_flow("datamodel dataset = d | comp count() as n, values(xdm.source.ipv4) "
                        "as ips by xdm.source.user.username")
    assert fl.emitted() == {"n", "ips", "xdm.source.user.username"}
    assert fl.kind("ips") == LC.ARRAY and fl.kind("n") == LC.SCALAR
    assert fl.lineage("ips") == {"xdm.source.ipv4"}
    assert fl.lineage("n") == set(), "a count carries no value"


def test_by_on_the_comp_line_and_comment_text_after_it():
    q = ("datamodel dataset = d\n| comp count() as n by a, b\n// a note | with a pipe\n"
         "| fields a, b, n")
    assert LC.final_comp_group(q) == ["a", "b"]
    q2 = ("datamodel dataset = d\n| comp count() as n\n    by a,\n       b // SUPPRESSION, keyed\n"
          "// on a alone, because\n| fields a, b, n")
    assert LC.final_comp_group(q2) == ["a", "b"], "comment text is never a key"


def test_final_comp_group_reads_a_by_on_the_comp_line():
    """The reader this replaced needed `by` at the START of a line, so it returned [] for a
    group written on the comp's own line -- the commoner way to write one."""
    q = "datamodel dataset = d\n| comp count() as n by xdm.event.type, xdm.observer.product\n"
    assert LC.final_comp_group(q) == ["xdm.event.type", "xdm.observer.product"]
    assert LC._final_comp_group_v070(q) == []


def test_final_comp_group_never_returns_comment_text():
    q = ("datamodel dataset = d\n| comp count() as n\n    by xdm.target.resource.id,"
         " xdm.event.type // SUPPRESSION. Keyed on the project, which is incident-unique here\n"
         "| fields xdm.target.resource.id, xdm.event.type, n\n")
    assert LC.final_comp_group(q) == ["xdm.target.resource.id", "xdm.event.type"]
    assert any("//" in k for k in LC._final_comp_group_v070(q))


def test_comp_by_fields_ignores_a_join_subquery_comp():
    """The group is the LAST TOP-LEVEL comp. A comp inside a join groups the subquery's rows."""
    q = ("datamodel dataset = d | alter k = xdm.target.resource.parent_id "
         "| join type = inner (datamodel dataset = d | comp max(_time) as t by k2) as j j.k2 = k "
         "| dedup xdm.source.user.identifier | fields xdm.source.user.identifier, k")
    fl = LC.column_flow(q)
    assert fl.last_comp_keys() is None and len(fl.subflows[0].comps) == 1
    assert LC.comp_by_fields(q) is None


def test_comp_by_fields_stops_at_the_subquery_bracket():
    """A subquery that ENDS on its comp let the old capture run past the bracket."""
    q = ("datamodel dataset = d | join type = inner (datamodel dataset = d "
         "| comp max(_time) as latest by k) as latest latest.k = org | fields org, latest")
    assert LC.comp_by_fields(q) is None
    assert any(") as latest" in k for k in LC._comp_by_fields_v070(q))


def test_a_comp_with_no_by_has_an_empty_group_not_none():
    assert LC.comp_by_fields("dataset = x | comp count() as n") == set()


def test_a_backticked_alias_is_read_whole():
    """The upstream shape `as `Failed Logins``. The old reader stopped at the space, called the
    alias `Failed`, and refused a key on the real name as not emitted."""
    q = ("datamodel dataset = d\n| comp count(xdm.event.type) as `Failed Logins` "
         "by xdm.target.user.username, xdm.source.ipv4\n| filter `Failed Logins` >= 4\n")
    assert "Failed Logins" in LC.output_fields(q)
    doc = {"name": "r", "suppression_enabled": True, "xql_query": "// threshold CHOSEN\n" + q,
           "suppression_fields": ["Failed Logins", "xdm.target.user.username"]}
    assert not any("WILL NOT RUN" in p for p in LC.correlation_problems(doc))


def test_addrawdata_with_an_alias_is_emitted_and_without_one_leaves_the_row_open():
    fl = LC.column_flow("datamodel dataset = d | comp count(xdm.event.type) as hits "
                        "by xdm.source.ipv4 addrawdata = true as raw")
    assert fl.emitted() == {"hits", "xdm.source.ipv4", "raw"}
    # The documentation makes the alias optional and does not name the default column, so a
    # later projection naming it cannot be called unproduced.
    fl = LC.column_flow("dataset = xdr_data | comp sum(Download) as total by Process_Path "
                        "addrawdata = true | fields Process_Path, total, raw_data")
    assert fl.unproduced == [] and fl.bounded


def test_an_unaliased_aggregate_makes_the_row_incomplete_not_wrong():
    fl = LC.column_flow("dataset = x | comp count() by h")
    assert not fl.bounded and fl.has("count") is None and fl.has("n") is None
    # a projection after it declares the row again, and the unseen name is not called unproduced
    fl = LC.column_flow("dataset = x | comp count() by h | fields h, count")
    assert fl.unproduced == [] and fl.bounded and fl.has("n") is False


def test_a_wildcard_aggregate_makes_the_row_incomplete():
    assert not LC.column_flow("dataset = x | comp sum(*) as * by h").bounded


def test_alter_assigns_several_names_and_tracks_value_lineage():
    fl = LC.column_flow(
        "datamodel dataset = d | alter u = coalesce(xdm.source.user.username, \"none\"), "
        "f = if(xdm.event.outcome = \"FAILED\", 1, 0), "
        "who = if(xdm.event.outcome = \"SUCCESS\", xdm.source.user.username, null) "
        "| comp sum(f) as fails, values(who) as got_in, count_distinct(u) as n by xdm.source.ipv4")
    assert fl.lineage("got_in") == {"xdm.source.user.username"}
    assert fl.lineage("got_in", LC.MEASURE) == {"xdm.source.user.username", "xdm.event.outcome"}
    assert fl.lineage("n") == set() and fl.lineage("n", LC.MEASURE) == {"xdm.source.user.username"}
    assert fl.lineage("fails") == set()


def test_arraystring_makes_a_scalar_and_a_new_name_leaves_the_old_an_array():
    fl = LC.column_flow("dataset = x | comp values(t) as tools by h "
                        "| alter tool_list = arraystring(tools, \", \") | fields h, tools, tool_list")
    assert fl.kind("tools") == LC.ARRAY and fl.kind("tool_list") == LC.SCALAR


def test_a_joined_display_string_or_a_piece_of_a_value_does_not_carry_it():
    """`arraystring(values(user), ", ")` names several accounts in one string, and the domain
    half of `split(user, "@")` is not the user. Both are DERIVED, never VALUE, so no predicate
    reading value lineage can take either for the account."""
    fl = LC.column_flow(
        "datamodel dataset = d | comp values(xdm.source.user.username) as names by h "
        "| alter joined = arraystring(names, \", \"), "
        "domain = arrayindex(split(h, \"@\"), 1) | fields h, joined, domain")
    assert fl.lineage("joined") == set()
    assert fl.lineage("joined", LC.DERIVED) == {"xdm.source.user.username"}
    assert fl.lineage("domain") == set() and fl.lineage("domain", LC.DERIVED) == {"h"}


def test_if_over_two_arrays_is_an_array_and_over_array_and_text_is_mixed():
    fl = LC.column_flow("dataset = x | comp values(a) as xs, values(b) as ys by h "
                        "| alter both = if(array_length(xs) > 0, xs, ys), "
                        "some = if(array_length(xs) > 0, xs, \"none\")")
    assert fl.kind("both") == LC.ARRAY and fl.kind("some") == LC.MIXED


def test_a_self_reference_reads_the_value_before_the_stage_and_is_recorded_by_shape():
    fl = LC.column_flow("dataset = x | comp values(t) as traffic, values(c) as clients by h "
                        "| alter traffic = arraystring(traffic, \" and \"), "
                        "clients = arraystring(clients, \", \")")
    assert fl.kind("traffic") == LC.SCALAR and fl.lineage("traffic", LC.DERIVED) == {"t"}
    assert [n for _, _, n in fl.same_stage_reads] == ["traffic", "clients"]
    assert {(r.target, r.shape, r.assignments) for r in fl.same_stage_detail} == {
        ("traffic", "self", 2), ("clients", "self", 2)}


def test_a_read_of_a_sibling_the_same_alter_introduces_abstains():
    """Cortex evaluates one alter's assignments in parallel, so `c` has no `a` to read. The model
    does not invent the sequential value: `c` has no lineage and an unknown kind, and the read is
    recorded as a sibling the stage introduces."""
    fl = LC.column_flow("datamodel dataset = d | alter a = lowercase(xdm.source.user.username), "
                        "c = a, e = concat(a, \"!\")")
    assert fl.lineage("c", LC.MEASURE) == set() and fl.kind("c") == LC.UNKNOWN
    assert fl.lineage("e", LC.MEASURE) == set()
    assert [(r.target, r.name, r.shape) for r in fl.same_stage_detail] == [
        ("c", "a", "sibling-new"), ("e", "a", "sibling-new")]


def test_a_read_of_a_sibling_that_existed_before_the_stage_reads_its_old_value():
    fl = LC.column_flow("datamodel dataset = d | alter a = xdm.source.user.username "
                        "| alter a = lowercase(a), c = a")
    assert fl.lineage("c") == {"xdm.source.user.username"}
    assert {(r.target, r.name, r.shape) for r in fl.same_stage_detail} == {
        ("a", "a", "self"), ("c", "a", "sibling-pre")}


def test_an_xdm_write_in_a_datamodel_query_is_recorded_by_how():
    fl = LC.column_flow(
        "datamodel dataset = d | comp values(c) as xdm.source.application.name, "
        "count() as `xdm.event.duration` by xdm.source.ipv4 "
        "| alter xdm.target.user.username = c2 "
        "| windowcomp lag(xdm.source.ipv4) as xdm.source.host.hostname "
        "| fields xdm.source.ipv4 as xdm.target.ipv4, xdm.source.application.name")
    assert [(w.name, w.how) for w in fl.xdm_writes] == [
        ("xdm.source.application.name", "comp alias"), ("xdm.event.duration", "comp alias"),
        ("xdm.target.user.username", "alter"), ("xdm.source.host.hostname", "windowcomp alias"),
        ("xdm.target.ipv4", "fields rename")]
    raw = LC.column_flow("dataset = r | alter xdm.source.user.username = user")
    assert raw.xdm_writes == [], "a raw dataset query has no data model to be read-only"


def test_the_editor_shapes_are_recorded_and_their_rewrite_is_clean():
    """The constructs the pack-building session reports the correlation editor marked, and the
    rewrite it reports the editor accepted. Recorded here, judged elsewhere."""
    rejected = LC.column_flow(
        "datamodel dataset = d | filter xdm.event.type = \"authentication\" "
        "| comp values(client) as xdm.source.application.name, values(t) as traffic "
        "by xdm.source.ipv4 "
        "| alter xdm.target.user.username = arrayindex(traffic, 0), "
        "traffic = arraystring(traffic, \" and \")")
    assert {w.how for w in rejected.xdm_writes} == {"comp alias", "alter"}
    assert [n for _, _, n in rejected.same_stage_reads] == ["traffic"]
    clean = LC.column_flow(
        "datamodel dataset = d | filter xdm.event.type = \"authentication\" "
        "| comp values(client) as clients, values(t) as traffic by xdm.source.ipv4 "
        "| alter client_list = arraystring(clients, \", \") "
        "| alter traffic_text = arraystring(traffic, \" and \") "
        "| fields xdm.source.ipv4, clients, client_list, traffic_text")
    assert clean.xdm_writes == [] and clean.same_stage_reads == []


def test_an_unknown_function_derives_and_never_carries_value():
    fl = LC.column_flow("dataset = x | alter y = frobnicate(xdm.source.ipv4)")
    assert fl.lineage("y") == set() and fl.lineage("y", LC.DERIVED) == {"xdm.source.ipv4"}
    assert fl.unknown_functions == {"frobnicate"}


def test_the_lineage_an_address_or_an_account_check_needs():
    """A count or a test of an address is not an address; a set of accounts carries them."""
    fl = LC.column_flow(
        "datamodel dataset = d | alter seen = if(xdm.source.ipv4 != null, \"y\", \"n\") "
        "| comp count_distinct(xdm.source.ipv4) as n, values(seen) as s, "
        "values(xdm.source.ipv4) as ips, values(xdm.source.user.username) as accounts by h")
    assert fl.lineage("n") == set() and fl.lineage("s") == set()
    assert fl.lineage("ips") == {"xdm.source.ipv4"}
    assert fl.lineage("accounts") == {"xdm.source.user.username"}
    assert fl.kind("accounts") == LC.ARRAY


def test_xdm_array_paths_are_arrays_and_raw_columns_unknown():
    fl = LC.column_flow("datamodel dataset = d | fields xdm.source.host.ipv4_addresses, "
                        "xdm.source.ipv4, d.raw_col")
    assert fl.kind("xdm.source.host.ipv4_addresses") == LC.ARRAY
    assert fl.kind("xdm.source.ipv4") == LC.SCALAR and fl.kind("d.raw_col") == LC.UNKNOWN


def test_a_projection_after_a_comp_naming_an_unproduced_column_is_recorded():
    q = ("datamodel dataset = d | comp count_distinct(xdm.target.ipv4) as distinct_targets "
         "by xdm.source.ipv4, xdm.source.is_internal_ip | filter distinct_targets > 10 "
         "| fields xdm.source.ipv4, xdm.source.is_internal_ip, xdm.event.type, distinct_targets")
    assert [n for _, _, n in LC.column_flow(q).unproduced] == ["xdm.event.type"]


def test_a_column_an_alter_creates_after_the_comp_is_produced():
    q = ("datamodel dataset = d | comp count() as n by xdm.target.resource.name "
         "| filter n >= 10 | alter dns_zone = xdm.target.resource.name "
         "| fields xdm.target.resource.name, dns_zone, n")
    fl = LC.column_flow(q)
    assert fl.unproduced == [] and fl.lineage("dns_zone") == {"xdm.target.resource.name"}


def test_a_column_an_alter_creates_after_the_comp_with_no_projection_is_emitted():
    """The old reader read only `as` aliases and `by` clauses when there was no projection, so
    a column altered into existence after the comp was 'not emitted'."""
    q = ("datamodel dataset = d | comp values(xdm.target.host.hostname) as devices "
         "by xdm.source.ipv4 | alter devices_text = arraystring(devices, \", \")")
    assert "devices_text" in LC.output_fields(q)
    assert "devices_text" not in LC._output_fields_v070(q)


def test_rename_exclusion_and_wildcard():
    fl = LC.column_flow("dataset = x | fields a as b, c, d_* | fields - c")
    assert fl.final.lookup("b") is not None and fl.final.lookup("a") is None
    assert fl.has("c") is False and fl.has("d_x") is None and fl.has("zz") is False
    assert fl.lineage("b") == {"a"}


def test_output_fields_keeps_a_trailing_projection_wildcard_verbatim():
    """The 0.7.0 contract: a caller testing endswith("*") skips, as it always has."""
    fl = LC.column_flow("datamodel dataset = d | comp count() as n by xdm.a | fields xdm.*, n")
    assert fl.emitted() == {"xdm.a", "n"} and fl.has("xdm.b") is False
    assert "xdm.*" in LC.output_fields("datamodel dataset = d | comp count() as n by xdm.a "
                                       "| fields xdm.*, n")


def test_a_leading_projection_wildcard_makes_the_output_unbounded():
    """`*.id` emits names no caller can see, and none of them tests for a leading wildcard."""
    assert LC.output_fields("datamodel dataset = d | fields xdm.event.type, *.id") is None


def test_an_explicitly_projected_system_column_is_emitted():
    assert LC.output_fields("datamodel dataset = d | fields _time, xdm.a") == {"_time", "xdm.a"}


def test_no_comp_and_no_projection_is_unbounded():
    assert LC.output_fields("dataset = x | filter a = 1") is None


def test_a_key_a_second_comp_drops_is_not_emitted():
    """The first comp's keys are aggregated away by the second. The old reader unioned every
    `by` clause and called `dev` emitted, so a rule that would not run passed."""
    q = "datamodel dataset = d | comp count() as n by dev, user | comp sum(n) as total by user"
    doc = {"name": "r", "suppression_enabled": True, "suppression_fields": ["dev"],
           "xql_query": q}
    assert any("WILL NOT RUN" in p for p in LC.correlation_problems(doc))


def test_windowcomp_iploc_arrayexpand_and_bin():
    fl = LC.column_flow("dataset = x | windowcomp lag(ip) by host sort asc _time as prev_ip "
                        "| iploc ip loc_country as country | arrayexpand tags "
                        "| bin _time span = 1h")
    assert fl.lineage("prev_ip") == {"ip"}
    assert fl.lineage("country", LC.DERIVED) == {"ip"} and fl.lineage("country") == set()
    assert fl.kind("tags") == LC.SCALAR


def test_union_of_a_subquery_and_of_a_dataset():
    fl = LC.column_flow("dataset = a | fields x | union (dataset = b | fields x, y)")
    assert fl.has("y") is True and set(fl.datasets) == {"a", "b"}
    assert "b_ds" in LC.column_flow("dataset = a | union b_ds | fields x").datasets


def test_a_join_or_union_leaves_the_row_unbounded_until_a_projection():
    """Their merge follows the documentation, which no installed correlation has confirmed, so
    nothing may be refused on a name's absence after one. A joined column the category names is
    not 'not emitted'."""
    q = ("datamodel dataset = x_raw\n"
         "| comp count() as hits by xdm.source.user.username, xdm.target.resource.parent_id\n"
         "| join type = left (dataset = org_lookup | comp max(tier) as org_tier by org_id) as o "
         "o.org_id = xdm.target.resource.parent_id\n")
    assert LC.column_flow(q).has("not_there") is None and LC.output_fields(q) is None
    doc = {"name": "r", "xql_query": q, "alert_category": "User Defined",
           "user_defined_category": "org_tier"}
    assert LC.category_problems(doc) == []


def test_a_stage_the_model_cannot_read_makes_the_row_unknown():
    fl = LC.column_flow("dataset = x | comp count() as n by h | call \"saved\"")
    assert not fl.bounded and fl.has("h") is None and fl.has("n") is None
    assert fl.notes and "call" in fl.notes[0][2]
    fl = LC.column_flow("dataset = x | comp count() as n by h | call \"saved\" | fields h, zzz")
    assert fl.unproduced == [] and fl.bounded


def test_an_inner_query_in_a_stage_argument_abstains():
    """Documented XQL the model does not read: its stage words would read as columns and its
    dataset would be lost. The readers answer as before, which keeps the lookup dataset."""
    q = ("datamodel dataset = d | filter xdm.source.user.username in "
         "(dataset = lookup_users | fields name) | comp count() as n by xdm.source.user.username")
    assert LC.column_flow(q).error and "inner query" in LC.column_flow(q).error
    assert LC.query_datasets(q) == {"d", "lookup_users"}


def test_config_dataset_in_and_a_preset_that_is_not_a_dataset():
    fl = LC.column_flow("config case_sensitive = false | datamodel dataset in (a_raw, b_raw) "
                        "| fields xdm.a")
    assert fl.datasets == ["a_raw", "b_raw"] and fl.mode == "datamodel"
    # A preset is recorded apart: a dataset name is something a modelling rule can model, and
    # A41's not-evaluable test reads the dataset list as exactly that.
    fl = LC.column_flow("preset = xdr_process | fields a")
    assert fl.presets == ["xdr_process"] and LC.query_datasets("preset = xdr_process") == set()


def test_a_join_condition_and_later_stages_read_qualified_and_merged_columns():
    q = ("dataset = w | dedup id | join type = left (dataset = w | alter prev_id = id "
         "| fields prev_id) as prev prev.prev_id = id | filter prev_id = null | fields id")
    fl = LC.column_flow(q)
    assert fl.unresolved == [] and fl.emitted() == {"id"}


def test_unresolved_reads_after_a_comp_are_recorded():
    fl = LC.column_flow("dataset = x | comp count() as n by h | filter _time > 0 | sort desc zz")
    assert sorted(n for _, _, n in fl.unresolved) == ["_time", "zz"]


def test_evaluating_against_a_flow_does_not_change_the_shared_flow():
    fl = LC.column_flow("dataset = x | comp count() as n by h | fields h, n")
    fl.evaluate("concat(nothing_here, h)")
    assert LC.column_flow("dataset = x | comp count() as n by h | fields h, n").unresolved == []
    assert fl.final.unresolved == []


@pytest.mark.parametrize("q", ["", "| | |", "dataset", "dataset = x | comp", "dataset = x | fields",
                               "dataset = x | join (", "dataset = x | alter = ", "((((",
                               '"unterminated', "dataset = x | union (",
                               "dataset = x | filter " + "(" * 3000 + "a" + ")" * 3000])
def test_malformed_text_never_raises(q):
    assert isinstance(LC.column_flow(q), LC.Flow)
    LC.output_fields(q)
    LC.comp_by_fields(q)
    LC.final_comp_group(q)
    LC.query_datasets(q)
    LC._filter_pinned(q)
    for text in (q, q.replace("dataset", "datamodel dataset", 1)):
        doc = {"name": "r", "xql_query": text, "suppression_enabled": True,
               "suppression_fields": ["a"], "search_window": "2 hours",
               "crontab": "*/10 * * * *", "suppression_duration": "1 hours"}
        LC.vocabulary_problems(doc, {"x": {"xdm.b"}})
        LC.shape_notices(doc, {"x": {"xdm.b"}}, {"x": set()})


@pytest.mark.parametrize("depth", [100, 400, 3000])
def test_a_deeply_bracketed_filter_never_raises_in_the_filter_checks(depth):
    q = "datamodel dataset = x | filter " + "(" * depth + 'xdm.a = "z"' + ")" * depth
    doc = {"name": "r", "xql_query": q}
    assert isinstance(LC.vocabulary_problems(doc, {"x": {"xdm.b"}}), list)
    assert isinstance(LC.shape_notices(doc, {"x": {"xdm.b"}}, {"x": set()}), list)


def test_pinned_filters_open_brackets_and_skip_choices():
    q = ('datamodel dataset = d | filter (xdm.a = "x") and xdm.b != "y" and '
         '(xdm.c = "1" or xdm.c = "2") '
         '| filter xdm.d = "z" or xdm.e = "w" | comp count() as n by xdm.a, xdm.c')
    assert LC._filter_pinned(q) == {"xdm.a"}


def test_filter_pinned_reads_up_to_the_last_comp():
    q = ('datamodel dataset = d | comp count() as n by u, t | filter t = "auth" '
         '| comp max(n) as m by u, t')
    assert LC._filter_pinned(q) == {"t"}
    assert LC._filter_pinned('datamodel dataset = d | comp count() as n by u, t '
                             '| filter t = "auth"') == set()


def test_a_wildcard_literal_pins_nothing():
    """XQL's documentation reads `*` in a string compared with `=` as a wildcard match."""
    assert LC._filter_pinned('datamodel dataset = d | filter xdm.a = "adm*" '
                             '| comp count() as n by xdm.a') == set()


# --- a walk that fails, or text that reads two ways: the readers answer as 0.7.0 did ----------
#
# The guard is the fallback, not a promise that nothing changes: `_is_unique_identifier` keeps its
# coalesce narrowing under `Flow.error`, deliberately, and the last test here pins that.

_FALLBACK_QUERIES = [
    "datamodel dataset = d\n| comp count() as n by a, b\n| fields a, b, n\n",
    'datamodel dataset = d\n| filter xdm.event.type = "x" and (a = "1" or a = "2")\n'
    "| comp count() as n\n    by xdm.event.type, a\n",
    "dataset = x\n| alter k = xdm.event.id\n| comp count() as n by k, host\n",
    ROLLUP_Q,
]


@pytest.mark.parametrize("q", _FALLBACK_QUERIES)
def test_a_model_failure_falls_back_to_the_070_readers(q, monkeypatch, fresh_flow_cache):
    def boom(*a, **k):
        raise RuntimeError("forced")
    monkeypatch.setattr(LC, "_walk", boom)
    assert LC.column_flow(q).error
    assert LC.output_fields(q) == LC._output_fields_v070(q)
    assert LC.comp_by_fields(q) == LC._comp_by_fields_v070(q)
    assert LC.final_comp_group(q) == LC._final_comp_group_v070(q)
    assert LC.query_datasets(q) == LC._query_datasets_v070(q)
    assert LC._filter_pinned(q) == LC._filter_pinned_v070(q)
    for key in ("a", "k", "host", "xdm.event.type"):
        assert LC._is_entity(key, q) == LC._is_entity_v070(key, q)
        assert LC._is_unique_identifier(key, q) == LC._is_unique_identifier_v070(key, q)


def test_the_coalesce_narrowing_is_the_one_answer_a_model_failure_does_not_restore(
        monkeypatch, fresh_flow_cache):
    """0.7.0 accepted a coalesce alias as unique when any token was an identifier. The narrowing
    reads the alias's one line through the 0.7.0 pattern when the model abstains, so the answer
    under a forced failure is the narrowed one, not 0.7.0's."""
    q = ("datamodel dataset = d\n| alter ref = coalesce(xdm.target.resource.name, "
         "xdm.target.resource.id)\n| comp count() as n by ref, owner\n")
    def boom(*a, **k):
        raise RuntimeError("forced")
    monkeypatch.setattr(LC, "_walk", boom)
    assert LC.column_flow(q).error
    assert LC._is_unique_identifier_v070("ref", q) is True
    assert LC._is_unique_identifier("ref", q) is False


# --- shapes the readers must NOT start refusing (no wrong advice) ---------------------------
#
# Each of these passes on 0.7.0 and was refused by an earlier draft of the model.

def _a41_doc(key, q, cron="0 * * * *", duration="24 hours"):
    return {"name": "r", "suppression_enabled": True, "suppression_fields": key,
            "suppression_duration": duration, "crontab": cron, "xql_query": q}


@pytest.mark.parametrize("q,key", [
    ("datamodel dataset = x\n| alter actor = coalesce(xdm.source.user.username, \"UNATTRIBUTED\")\n"
     "| comp count() as n by actor, xdm.event.type\n| alter actor = lowercase(actor)\n"
     "| fields actor, xdm.event.type, n\n", ["actor", "xdm.event.type"]),
    ("datamodel dataset = x\n| alter actor = xdm.source.user.username\n"
     "| alter actor = lowercase(actor)\n| comp count() as n by actor, xdm.event.type\n"
     "| fields actor, xdm.event.type, n\n", ["actor", "xdm.event.type"]),
    ("datamodel dataset = x\n| join type = inner (\n    datamodel dataset = x\n"
     "    | alter org = xdm.target.resource.parent_id\n    | comp max(_time) as latest by org\n"
     "  ) as l l.org = xdm.target.resource.parent_id\n| fields org, xdm.event.type, latest\n",
     ["org", "xdm.event.type"]),
])
def test_an_alias_reassigned_or_built_in_a_subquery_still_names_its_entity(q, key):
    assert LC.correlation_problems(_a41_doc(key, q)) == []


@pytest.mark.parametrize("rhs", [
    'concat(xdm.source.user.username, "@", xdm.source.ipv4)',
    'arrayindex(regextract(xdm.target.url, "h"), 0)',
    "to_integer(xdm.source.process.pid)",
    "extract_url_host(xdm.target.url)",
    "some_future_fn(xdm.source.user.username)",
])
def test_an_alias_derived_from_an_entity_is_still_an_entity(rhs):
    """A key built from an entity still separates one thing from another. Reading lineage at
    VALUE only would refuse every one of these; the entity test reads DERIVED and only widens."""
    q = (f"datamodel dataset = x\n| alter k = {rhs}\n| comp count() as n by k, xdm.event.type\n"
         "| fields k, xdm.event.type, n")
    assert LC._is_entity("k", q)
    assert LC.correlation_problems(_a41_doc(["k", "xdm.event.type"], q)) == []


def test_the_second_assignment_of_a_multi_assignment_alter_is_read():
    """The old alias lookup read only the first assignment on an alter's line."""
    q = ("datamodel dataset = x\n| alter attempts = 1, target_username = xdm.target.user.username\n"
         "| comp count() as n by target_username, xdm.event.type\n")
    assert not LC._is_entity_v070("target_username", q)
    assert LC._is_entity("target_username", q)


@pytest.mark.parametrize("label,doc", [
    ("category and key after a trailing-backslash literal", {
        "alert_category": "User Defined", "user_defined_category": "host_label",
        "suppression_fields": ["xdm.source.host.hostname", "host_label"],
        "xql_query": 'datamodel dataset = winlog_raw\n'
                     '| filter xdm.target.file.path contains "\\Temp\\"\n'
                     '| comp count() as hits by xdm.source.host.hostname\n'
                     '| alter host_label = lowercase(xdm.source.host.hostname)\n'
                     '| filter hits >= 3 // threshold CHOSEN\n'
                     '| fields xdm.source.host.hostname, hits, host_label'}),
    ("rollup exemption after a trailing-backslash literal", {
        "suppression_fields": ["xdm.event.type", "xdm.observer.product"],
        "xql_query": 'datamodel dataset = winlog_raw\n'
                     '| filter xdm.target.file.path contains "\\Temp\\"\n'
                     '| comp count() as hits\n    by xdm.event.type, xdm.observer.product\n'
                     '| filter hits >= 3 // threshold CHOSEN'}),
    ("key after a trailing-backslash literal in an alter", {
        "suppression_fields": ["xdm.source.host.hostname", "host_label"],
        "xql_query": 'datamodel dataset = winlog_raw\n'
                     '| comp count() as hits by xdm.source.host.hostname\n'
                     '| alter path_hint = "C:\\Temp\\"\n'
                     '| alter host_label = lowercase(xdm.source.host.hostname)\n'
                     '| filter hits >= 3 // threshold CHOSEN\n'
                     '| fields xdm.source.host.hostname, hits, path_hint, host_label'}),
])
def test_a_literal_ending_in_a_backslash_adds_no_refusal(label, doc):
    doc = dict({"name": "t", "suppression_enabled": True, "suppression_duration": "1 hours",
                "crontab": "0 */6 * * *"}, **doc)
    modelled = {"winlog_raw": {"xdm.source.host.hostname", "xdm.event.type",
                               "xdm.observer.product", "xdm.target.file.path"}}
    assert LC.correlation_problems(doc, modelled) == [], label


# --- the identity twins ----------------------------------------------------------------------
#
# cortex-platform-xdm-author's house convention asks a modelling rule to write
# xdm.<side>.identity.<leaf> beside xdm.<side>.user.<leaf> for the same principal. A key on the
# twin names the same account, so the entity test must judge the two families alike. This pins
# the pairing inside this bundle; a caller holding both compares it with xdm-author's own list.

@pytest.mark.parametrize("side", ["source", "target", "intermediate"])
@pytest.mark.parametrize("leaf", ["username", "upn", "identifier", "identity_type", "user_type",
                                  "domain"])
def test_an_identity_twin_is_judged_like_its_user_path(side, leaf):
    user, twin = f"xdm.{side}.user.{leaf}", f"xdm.{side}.identity.{leaf}"
    assert bool(LC.ENTITY_SHAPED.search(user)) == bool(LC.ENTITY_SHAPED.search(twin))


def test_the_account_leaves_are_entities_in_both_families():
    for fam in ("user", "identity"):
        for leaf in ("username", "upn", "identifier"):
            assert LC._is_entity(f"xdm.source.{fam}.{leaf}", "")


# --- the names an importing caller relies on must survive ------------------------------------

CALLER_IMPORTS = (
    "output_fields", "comp_by_fields", "query_datasets", "provenance_fields",
    "uncited_corroboration_claim", "suppression_notices", "suppression_problems", "prose_problems",
    "correlation_problems", "category_problems", "alert_field_map", "alert_mapping_problems",
    "ENTITY_SHAPED", "UNIQUE_SHAPED", "CONTAINER_SHAPED", "SUPPRESSION_JUSTIFIED",
    "GROUPING_ARTIFACTS", "CORROBORATION_CLAIM", "THRESHOLD_PROVENANCE", "REQUIRED_SCALARS",
    "QUERY_IN_PROSE", "PROSE_KEYS", "SOURCE_LINK", "CMD_ARTIFACT", "_is_entity",
    "_is_unique_identifier", "_filter_pinned", "_a41_unjudgeable_dataset",
)


def test_every_name_a_caller_imports_is_still_here():
    """A caller that builds packs re-exports these by name at import, and a missing one does not
    degrade: it crashes that caller's whole correlation check on every pack. Listed here because
    this bundle may not read that one's files."""
    missing = [n for n in CALLER_IMPORTS if not hasattr(LC, n)]
    assert not missing, missing


def test_no_function_here_opens_its_docstring_with_a_law_it_was_not_given():
    """An importing caller's law census reads every function in this file and credits a label to
    any whose docstring OPENS with `LAW` and it. Only the predicates that already enforce one
    may."""
    import ast
    allowed = {"suppression_notices": "A41", "suppression_problems": "A41",
               "prose_problems": "N21", "alert_mapping_problems": "A47"}
    src = pathlib.Path(LC.__file__).read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.FunctionDef):
            m = re.match(r"LAWS? ([AN]\d+)", ast.get_docstring(node) or "")
            if m:
                assert allowed.get(node.name) == m.group(1), node.name


# --- the modelled map may say what a path can CARRY -----------------------------------------
#
# A caller's map is an existence fact first, and every check that asks "is this field in the
# datamodel output" reads only that. It MAY also carry, per path, the constants every branch can
# assign and whether any branch is open. These tests build that shape locally: this bundle never
# imports its caller, and reads an attribute, not a class.

class _Fields(set):
    def __init__(self, paths=(), constants=None):
        super().__init__(paths)
        self.constants = dict(constants or {})


_PAD = {"values": ["", None], "open": False}
_PAD_MODEL = {"a47_raw": _Fields(A47_MODELLED["a47_raw"] | {"xdm.target.ipv4"},
                                 {"xdm.target.ipv4": _PAD})}
_IP_QUERY = A47_QUERY.rstrip("\n") + ", xdm.target.ipv4\n"


def test_field_facts_reads_the_attribute_the_mapping_and_nothing():
    attr = _Fields({"xdm.x"}, {"xdm.x": {"values": ["a"], "open": False}})
    mapping = {"xdm.x": {"values": ["a"], "open": False}}
    assert LC.field_facts(attr, "xdm.x") == (frozenset({"a"}), False)
    assert LC.field_facts(mapping, "xdm.x") == (frozenset({"a"}), False)
    assert LC.field_facts({"xdm.x"}, "xdm.x") is None
    assert LC.field_facts(attr, "xdm.y") is None


def test_placeholder_closed_values_and_fillable():
    f = _Fields({"xdm.a", "xdm.b", "xdm.c"},
                {"xdm.a": _PAD, "xdm.b": {"values": ["audit", None], "open": False},
                 "xdm.c": {"values": [""], "open": True}})
    assert LC.is_placeholder_only(f, "xdm.a") and not LC.is_placeholder_only(f, "xdm.c")
    assert LC.closed_values(f, "xdm.b") == frozenset({"audit"})
    assert LC.closed_values(f, "xdm.c") is None
    assert LC.fillable(f) == {"xdm.b", "xdm.c"}
    assert LC.fillable({"xdm.a"}) == {"xdm.a"}, "a plain set carries no facts: all fillable"


def test_a47_asks_nothing_of_a_path_padded_on_every_branch():
    problems = LC.alert_mapping_problems(_a47(fields=FULL_MAP, query=_IP_QUERY), _PAD_MODEL)
    assert not any("IP grouping artifact" in p for p in problems)


def test_a47_still_asks_when_any_branch_can_carry_an_address():
    model = {"a47_raw": _Fields(_PAD_MODEL["a47_raw"],
                                {"xdm.target.ipv4": {"values": [""], "open": True}})}
    problems = LC.alert_mapping_problems(_a47(fields=FULL_MAP, query=_IP_QUERY), model)
    assert any("IP grouping artifact" in p for p in problems)


def test_a47_reads_a_plain_set_exactly_as_before():
    plain = {"a47_raw": set(_PAD_MODEL["a47_raw"])}
    problems = LC.alert_mapping_problems(_a47(fields=FULL_MAP, query=_IP_QUERY), plain)
    assert any("IP grouping artifact" in p for p in problems)


def test_a47_one_dataset_that_fills_the_path_keeps_the_obligation():
    model = dict(_PAD_MODEL, b_raw={"xdm.target.ipv4"})
    q = "datamodel dataset in (a47_raw, b_raw)\n| fields xdm.target.ipv4\n"
    problems = LC.alert_mapping_problems(_a47(fields=FULL_MAP, query=q), model)
    assert any("IP grouping artifact" in p for p in problems)


def test_a_mapping_shaped_entry_is_read_and_does_not_raise():
    model = {"a47_raw": {p: {"values": [], "open": True} for p in A47_MODELLED["a47_raw"]}}
    model["a47_raw"]["xdm.target.ipv4"] = _PAD
    problems = LC.alert_mapping_problems(_a47(fields=FULL_MAP, query=_IP_QUERY), model)
    assert not any("IP grouping artifact" in p for p in problems)


def test_a_mapping_onto_a_padded_path_is_noted():
    """The mirror. A column mapped to a path the model only ever pads lands empty on every
    alert, and because the field exists in the datamodel output nothing else says so."""
    fields = dict(FULL_MAP, action_remote_ip="xdm.target.ipv4")
    problems = LC.alert_mapping_problems(_a47(fields=fields, query=_IP_QUERY), _PAD_MODEL)
    mirror = [p for p in problems if "assigns only the empty string or null" in p]
    assert len(mirror) == 1 and "'action_remote_ip'" in mirror[0]


def test_the_mirror_is_silent_where_any_dataset_fills_the_path_or_no_facts_exist():
    fields = dict(FULL_MAP, action_remote_ip="xdm.target.ipv4")
    filled = dict(_PAD_MODEL, b_raw={"xdm.target.ipv4"})
    q = "datamodel dataset in (a47_raw, b_raw)\n| fields xdm.target.ipv4\n"
    for model, query in ((filled, q), ({"a47_raw": set(_PAD_MODEL["a47_raw"])}, _IP_QUERY)):
        problems = LC.alert_mapping_problems(_a47(fields=fields, query=query), model)
        assert not any("assigns only the empty string or null" in p for p in problems)


_V6_QUERY = A47_QUERY.rstrip("\n") + ", xdm.source.ipv4, xdm.source.ipv6\n"
_V6_PAD_MODEL = {"a47_raw": _Fields(A47_MODELLED["a47_raw"]
                                    | {"xdm.source.ipv4", "xdm.source.ipv6"},
                                    {"xdm.source.ipv6": _PAD})}


def test_a_padded_ipv6_twin_is_asked_for_only_without_the_facts_and_noted_once_mapped():
    """The both-families law asks for the IPv6 twin only where the model can FILL the IPv6
    field. With the per-path facts, a model that only pads it asks for nothing, and a twin mapped
    onto the pad is the mirror, whose message says why. Without them every assigned path reads
    as fillable, so the twin is asked for: the over-ask the reference page states."""
    plain = {"a47_raw": set(_V6_PAD_MODEL["a47_raw"])}
    v4_only = _a47(fields=dict(FULL_MAP, action_remote_ip="xdm.source.ipv4"), query=_V6_QUERY)
    both = _a47(fields=dict(FULL_MAP, action_remote_ip="xdm.source.ipv4",
                            action_remote_ip_v6="xdm.source.ipv6"), query=_V6_QUERY)

    def notes(doc, model, what):
        return [p for p in LC.alert_mapping_coverage_problems(doc, model) if what in p]

    assert not notes(v4_only, _V6_PAD_MODEL, "INFO-CORR-BOTH-IP-FAMILIES")
    assert notes(v4_only, plain, "INFO-CORR-BOTH-IP-FAMILIES")
    mirror = notes(both, _V6_PAD_MODEL, "lands EMPTY")
    assert len(mirror) == 1 and "'action_remote_ip_v6'" in mirror[0]
    assert "only where the model can fill the IPv6 field" in mirror[0]
    assert not notes(both, plain, "lands EMPTY")
    v4_mirror = LC.alert_mapping_problems(
        _a47(fields=dict(FULL_MAP, action_remote_ip="xdm.target.ipv4"), query=_IP_QUERY),
        _PAD_MODEL)
    assert not [p for p in v4_mirror if "IPv6" in p and "lands EMPTY" in p]


def test_a22_does_not_claim_a_padded_path_is_unassigned():
    """The map stays an EXISTENCE fact for A22: a padded field is in the datamodel output, so
    A22 must not say no modelling rule assigns it. Whether a category taken from a field that is
    empty on every alert deserves its own notice is a separate question this does not answer."""
    doc = {"name": "r", "alert_category": "User Defined",
           "user_defined_category": "xdm.target.ipv4",
           "xql_query": "datamodel dataset = a47_raw\n| fields xdm.*\n"}
    assert not any("no modelling rule assigns" in p
                   for p in LC.category_problems(doc, _PAD_MODEL))


def test_load_modelled_json_reads_both_shapes():
    got = LC.load_modelled_json({"a_raw": ["xdm.a"],
                                 "b_raw": {"xdm.t": {"values": ["", None], "open": False},
                                           "xdm.u": "not a facts entry"}})
    assert got["a_raw"] == {"xdm.a"}
    assert LC.is_placeholder_only(got["b_raw"], "xdm.t")
    assert LC.field_facts(got["b_raw"], "xdm.u") == (frozenset(), True)


# --- the entry points, and the command line --------------------------------------------------

@pytest.mark.parametrize("doc,model", [
    (_a47(strategy="AUTO", fields=FULL_MAP), A47_MODELLED),
    (_a47(), A47_MODELLED),
    (_a47(fields=FULL_MAP), A47_MODELLED),
    (_a47(fields={"agent_hostname": "xdm.source.host.hostname"},
          query="datamodel dataset = a47_raw\n| fields xdm.source.host.hostname\n"), A47_MODELLED),
    (_a47(fields=dict(FULL_MAP, action_remote_ip="xdm.target.ipv4"), query=_IP_QUERY), _PAD_MODEL),
    (_a47(strategy="AUTO"), None),
    (_a47(fields={"action_remote_ip": ""}), A47_MODELLED),
])
def test_a47_is_its_declaration_half_then_its_coverage_half(doc, model):
    """A caller may refuse the declaration half and keep the coverage half a notice, so the two
    are callable apart; together they are exactly what A47 always returned."""
    declared = LC.alert_mapping_declaration_problems(doc, model)
    covered = LC.alert_mapping_coverage_problems(doc, model)
    assert LC.alert_mapping_problems(doc, model) == declared + covered
    strategy = str(doc.get("mapping_strategy") or "").upper()
    maps = any(str(v).strip() for v in (doc.get("alert_fields") or {}).values())
    assert bool(declared) == (strategy != "CUSTOM" or not maps)
    assert not any("mapping_strategy" in p for p in covered)


@pytest.mark.parametrize("fields", [{}, {"action_remote_ip": ""}, {"a": "", "b": []},
                                    {"a": None}])
def test_custom_mapping_nothing_is_the_declaration_half(fields):
    """Keys with no value behind any of them map nothing, exactly as an empty block does."""
    declared = LC.alert_mapping_declaration_problems(_a47(fields=fields))
    assert len(declared) == 1 and "maps nothing" in declared[0]
    assert not LC.alert_mapping_declaration_problems(
        _a47(fields=dict(fields, agent_hostname="xdm.source.host.hostname")))


# The declaration half refuses AUTO and an empty CUSTOM alike, so a remedy pointing from one to
# the other sends the author into the second refusal. The first form of the CUSTOM message ended
# "Either populate it or say AUTO and mean it". A caller's gate may pin the same thing.
_OFFERS_AUTO = re.compile(r"\b(?:say|use|set|choose|switch\s+to|keep|leave)\s+`?AUTO\b", re.I)

_DECL_MODEL = {"a47_raw": _Fields(A47_MODELLED["a47_raw"]
                                  | {"xdm.source.ipv4", "xdm.source.ipv6", "xdm.target.ipv4"},
                                  {"xdm.target.ipv4": _PAD})}


@pytest.mark.parametrize("strategy,fields", [
    ("CUSTOM", {}), ("CUSTOM", {"action_remote_ip": ""}), ("CUSTOM", {"a": None}),
    ("AUTO", None), ("AUTO", FULL_MAP), (None, None),
])
@pytest.mark.parametrize("model", [None, A47_MODELLED, _DECL_MODEL, {"other_raw": {"xdm.x"}}])
def test_the_declaration_remedy_populates_the_map_and_never_offers_auto(strategy, fields, model):
    declared = LC.alert_mapping_declaration_problems(_a47(strategy=strategy, fields=fields),
                                                    model)
    assert len(declared) == 1
    assert not _OFFERS_AUTO.search(declared[0]), declared[0]
    assert "populate" in declared[0]
    if strategy == "CUSTOM":
        assert "Dropping CUSTOM is no remedy" in declared[0]


def test_the_declaration_remedy_names_the_columns_the_source_can_fill():
    """Given the caller's map, the remedy names what to populate the map WITH: the account, the
    far party from any IPv4 field and its IPv6 key, the host. A path the model only pads is
    never offered."""
    text = LC.alert_mapping_declaration_problems(_a47(fields={}), _DECL_MODEL)[0]
    assert "'actor_effective_username' from ['xdm.source.user.username']" in text
    assert "'agent_hostname' from ['xdm.source.host.hostname']" in text
    assert "'action_remote_ip' from ['xdm.source.ipv4']" in text
    assert "'action_remote_ip_v6' (the IPv6 key) from ['xdm.source.ipv6']" in text
    assert "xdm.target.ipv4" not in text and "far party" in text
    assert "Map those the alert is about, each to a column the query emits." in text
    bare = LC.alert_mapping_declaration_problems(_a47(fields={}))[0]
    assert "'actor_effective_username'" in bare and "given the caller's map" in bare
    assert "'action_remote_ip_v6', which an alert from an IPv6 source was observed to fill" \
        in bare, "without a map the remedy still names the IPv6 key, confirmed as the pages say"
    nothing = LC.alert_mapping_declaration_problems(_a47(fields={}),
                                                    {"a47_raw": {"xdm.event.type"}})[0]
    assert "fills none of the grouping-artifact fields" in nothing


@pytest.mark.parametrize("doc", [
    _a47(fields={}), _a47(strategy="AUTO"), _a47(fields=FULL_MAP), _a47(fields={"a": ""}),
])
def test_the_map_names_columns_and_never_decides_the_declaration(doc):
    verdicts = {bool(LC.alert_mapping_declaration_problems(doc, m))
                for m in (None, A47_MODELLED, _DECL_MODEL, {"a47_raw": set()})}
    assert len(verdicts) == 1


def test_the_warning_and_shape_entry_points_take_a_document_and_return_sentences():
    doc = _a47(fields=FULL_MAP)
    assert LC.correlation_warnings(doc) == [] and LC.correlation_warnings(doc, A47_MODELLED) == []
    # No comp and no filter: every record it reads is an alert, which is a shape notice.
    notes = LC.shape_notices(doc, A47_MODELLED, {})
    assert notes and all(isinstance(n, str) and n.startswith("INFO-CORR-") for n in notes)
    filtered = _a47(fields=FULL_MAP, query=A47_QUERY.replace(
        "| fields", '| filter xdm.source.user.username = "svc-backup" and '
        'xdm.source.host.hostname != null\n| fields'))
    assert LC.shape_notices(filtered) == [] and LC.shape_notices(filtered, A47_MODELLED, {}) == []
    assert LC.correlation_warnings(None) == [] and LC.shape_notices("not a mapping") == []


def _run_cli(tmp_path, monkeypatch, capsys, doc, *flags):
    yaml = pytest.importorskip("yaml")
    path = tmp_path / "r.yml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["lint_correlation.py", *flags, str(path)])
    code = LC.main()
    return code, capsys.readouterr().out


def test_the_cli_refuses_a47s_declaration_half_as_the_gate_does(tmp_path, monkeypatch, capsys):
    """Run standalone, the command line used to skip A47 entirely, and then reported all of it as
    a notice while a release gate importing these predicates REFUSED the declaration half: exit 0
    here on a rule that gate refuses. The declaration half now refuses here too, and the coverage
    half is withheld for that rule, as the gate withholds it."""
    import json as _json
    auto = _a47(strategy="AUTO", fields=dict(FULL_MAP, action_remote_ip="missing_column"))
    assert any("does not emit" in p for p in LC.alert_mapping_coverage_problems(auto))
    code, out = _run_cli(tmp_path, monkeypatch, capsys, auto, "--format", "json")
    found = _json.loads(out)["findings"]
    assert code == 1 and [f["severity"] for f in found if "INERT" in f["text"]] == ["problem"]
    assert not [f for f in found if "does not emit" in f["text"]], "coverage withheld"
    for doc in (_a47(), _a47(strategy=None, fields=FULL_MAP),
                _a47(fields={"action_remote_ip": ""})):
        code, out = _run_cli(tmp_path, monkeypatch, capsys, doc)
        assert code == 1 and "mapping_strategy" in out


def test_the_cli_reports_a47s_coverage_half_as_a_notice(tmp_path, monkeypatch, capsys):
    """With no map it judges the coverage that needs none, and a notice never changes the exit
    status."""
    doc = _a47(fields={"actor_effective_username": "xdm.source.user.username",
                       "action_remote_ip": "missing_column"},
               query="datamodel dataset = a47_raw\n| fields xdm.source.user.username\n")
    code, out = _run_cli(tmp_path, monkeypatch, capsys, doc)
    assert "NOTICE" in out and "does not emit" in out and "PROBLEM" not in out and code == 0


def test_the_cli_prints_warnings_at_warning_severity(tmp_path, monkeypatch, capsys):
    q = ("datamodel dataset = pk_raw\n| comp count() as n by xdm.source.user.username, "
         "xdm.event.type, xdm.target.resource.parent_id\n")
    code, out = _run_cli(tmp_path, monkeypatch, capsys,
                         {"name": "r", "suppression_enabled": True, "xql_query": q,
                          "suppression_fields": ["xdm.source.user.username", "xdm.event.type"],
                          "mapping_strategy": "CUSTOM",
                          "alert_fields": {"actor_effective_username": "xdm.source.user.username"}},
                         "--format", "json")
    import json as _json
    sev = {f["severity"] for f in _json.loads(out)["findings"]}
    assert "warning" in sev and code == 0


def test_the_cli_reads_a_modelled_map_file(tmp_path, monkeypatch, capsys):
    import json as _json
    model = tmp_path / "map.json"
    model.write_text(_json.dumps({"a47_raw": {p: {"values": [], "open": True}
                                              for p in A47_MODELLED["a47_raw"]}}))
    doc = _a47(fields={"agent_hostname": "xdm.source.host.hostname"},
               query="datamodel dataset = a47_raw\n| fields xdm.source.host.hostname\n")
    code, out = _run_cli(tmp_path, monkeypatch, capsys, doc, "--modelled", str(model))
    assert "USER grouping artifact" in out and code == 0
    code, out = _run_cli(tmp_path, monkeypatch, capsys, doc)
    assert "USER grouping artifact" not in out, "no map: the conditional core is not judged"


def test_the_cli_refuses_a_modelled_map_it_cannot_read(tmp_path, monkeypatch, capsys):
    bad = tmp_path / "map.json"
    bad.write_text("[1, 2]")
    code, _ = _run_cli(tmp_path, monkeypatch, capsys, _a47(fields=FULL_MAP), "--modelled", str(bad))
    assert code == 2


# --- what the rule emits: a projection after a comp, and the suppression key ------------------
#
# Every query below is invented. The refusals act only on a name the bounded final row does not
# hold, and say nothing on a query the column-flow model abstains on.

def _rule(query, **extra):
    doc = {"name": "r", "xql_query": query}
    doc.update(extra)
    return doc


def _codes(texts, code):
    return [t for t in texts if t.startswith(code)]


_UNPRODUCED_Q = ("datamodel dataset = fw_raw\n"
                 "| filter xdm.event.type = \"DENY\"\n"
                 "| comp count() as denials, count_distinct(xdm.target.ipv4) as targets "
                 "by xdm.source.ipv4, xdm.source.is_internal_ip\n"
                 "| fields xdm.source.ipv4, xdm.source.is_internal_ip, xdm.event.type, denials, "
                 "targets\n")


def test_a_projection_naming_a_column_the_comp_never_produced_is_refused():
    """The shape the pack-building session reports failing the whole pack install with a 101704:
    `xdm.event.type` filtered on, never a `by` key, then projected after the comp."""
    problems = LC.correlation_problems(_rule(_UNPRODUCED_Q))
    hits = _codes(problems, "ERR-CORR-PROJECT-UNPRODUCED")
    assert len(hits) == 1 and "'xdm.event.type'" in hits[0] and "line 4" in hits[0]
    assert "101704" in hits[0]


@pytest.mark.parametrize("q", [
    # alters after the comp, one of them after a filter, then a sort: every name is produced
    ("datamodel dataset = gw_raw\n| comp count() as checks, sum(passed) as passes by ws\n"
     "| alter unevaluated = checks - passes, coverage_percent = divide(passes, checks)\n"
     "| filter checks > 0 // Threshold: CHOSEN, an existence guard\n"
     "| alter coverage_band = if(coverage_percent < 50, \"LOW\", \"OK\")\n| sort desc checks\n"
     "| fields ws, checks, passes, unevaluated, coverage_percent, coverage_band\n"),
    # no comp: a projection names source fields
    "datamodel dataset = x_raw\n| fields xdm.event.id, xdm.alert.category\n",
    # a case-only difference is never refused
    "datamodel dataset = x_raw\n| comp count() as n by Host\n| fields host, N\n",
    # a join after the comp leaves the row unknown until a projection declares it
    ("datamodel dataset = x_raw\n| comp count() as n by k\n"
     "| join (datamodel dataset = y_raw | fields k, owner) as o o.k = k\n| fields k, n, owner\n"),
])
def test_a_projection_of_produced_or_unknowable_columns_passes(q):
    assert not _codes(LC.correlation_problems(_rule(q)), "ERR-CORR-PROJECT-UNPRODUCED")


def test_a_query_the_model_abstains_on_is_never_refused_for_its_projection():
    q = _UNPRODUCED_Q.replace("\"DENY\"", "\"DE\\\\\"NY\"")
    assert LC.column_flow(q).error
    assert not LC.projection_problems(_rule(q))


def test_a_suppression_key_a_later_comp_drops_is_refused_on_the_final_row():
    q = ("datamodel dataset = auth_raw\n"
         "| comp count() as fails by xdm.source.ipv4, xdm.source.user.username\n"
         "| comp sum(fails) as total, count() as accounts by xdm.source.ipv4\n"
         "| fields xdm.source.ipv4, total, accounts\n")
    doc = _rule(q, suppression_enabled=True,
                suppression_fields=["xdm.source.ipv4", "xdm.source.user.username"])
    hits = [p for p in LC.correlation_problems(doc) if p.startswith("suppression field(s)")]
    assert len(hits) == 1 and "xdm.source.user.username" in hits[0]
    assert "later comp" in hits[0]


def test_a_suppression_key_differing_only_in_case_is_not_refused():
    q = "datamodel dataset = auth_raw\n| comp count() as n by Host\n| fields Host, n\n"
    doc = _rule(q, suppression_enabled=True, suppression_fields=["host"])
    assert not [p for p in LC.correlation_problems(doc) if p.startswith("suppression field(s)")]


# --- the alert text: what a `$name` substitutes ----------------------------------------------

_TEMPLATE_Q = ("datamodel dataset = scan_raw\n"
               "| comp values(xdm.observer.name) as observers, count() as hits "
               "by xdm.source.ipv4\n"
               "| alter zone = lowercase(xdm.source.ipv4)\n"
               "| fields xdm.source.ipv4, observers, hits, zone\n")


def test_a_substituted_field_an_aggregate_consumed_is_refused_and_named():
    doc = _rule(_TEMPLATE_Q, alert_description="Scan from $xdm.source.ipv4 seen by "
                                               "$xdm.observer.name.")
    hits = _codes(LC.correlation_problems(doc), "ERR-CORR-TEMPLATE-UNRESOLVED")
    assert len(hits) == 1 and "$xdm.observer.name" in hits[0] and "observers" in hits[0]


def test_a_column_an_alter_makes_after_the_comp_and_punctuation_after_a_name_pass():
    doc = _rule(_TEMPLATE_Q, alert_name="Scan from $xdm.source.ipv4. Zone $zone, $hits hits",
                alert_description="Seen by $observers.Next $xdm.source.ipv4.Then")
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-TEMPLATE-UNRESOLVED")
    assert not _codes(LC.correlation_warnings(doc), "WARN-CORR-TEMPLATE-UNRESOLVED")


def test_a_name_the_query_reads_is_refused_although_not_an_xdm_path():
    q = ("dataset = audit_raw\n| comp values(outcome) as outcomes by actor\n"
         "| fields actor, outcomes\n")
    doc = _rule(q, alert_description="$actor got $outcome")
    assert _codes(LC.correlation_problems(doc), "ERR-CORR-TEMPLATE-UNRESOLVED")


@pytest.mark.parametrize("q,text", [
    ("datamodel dataset = x_raw\n| filter xdm.event.type = \"a\"\n"
     "| fields xdm.source.ipv4, xdm.event.type\n", "Seen at $_time from $xdm.source.ipv4"),
    ("dataset = x_raw\n| filter a = 1\n| fields user_name, source_ip\n",
     "Inserted $_insert_time for $user_name"),
])
def test_a_system_column_the_platform_keeps_without_a_comp_is_not_refused(q, text):
    assert not _codes(LC.correlation_problems(_rule(q, alert_description=text)),
                      "ERR-CORR-TEMPLATE-UNRESOLVED")


@pytest.mark.parametrize("name", ["_collector_name", "_reporting_device_name",
                                  "_final_reporting_device_ip"])
def test_every_system_field_a_raw_row_returns_unasked_is_not_refused(name):
    """The documentation: a dataset query returns "all current system fields", stated or not.
    The model names the common ones only, so on a raw row no comp has closed ANY name beginning
    `_` is one it cannot rule out, read in the filter or not. Upstream content reads these three.
    """
    q = (f"dataset = vendor_raw\n| filter {name} != null and action = \"deny\"\n"
         "| fields user_name, src_ip\n")
    doc = _rule(q, alert_name=f"Deny on ${name} for $user_name",
                alert_description=f"Deny reported by ${name}",
                suppression_enabled=True, suppression_fields=["user_name", name])
    problems = LC.correlation_problems(doc)
    assert not _codes(problems, "ERR-CORR-TEMPLATE-UNRESOLVED")
    assert not [p for p in problems if p.startswith("suppression field(s)")]
    assert not _codes(LC.correlation_warnings(doc), "WARN-CORR-TEMPLATE-UNRESOLVED")
    fl = LC.column_flow(q)
    assert fl.has(name) is None and fl.has("not_a_column") is False
    projected = q.replace("src_ip\n", f"src_ip, {name}\n")
    assert LC.column_flow(projected).has(name) is True and not LC.projection_problems(
        _rule(projected))


@pytest.mark.parametrize("q,text", [
    # a comp drops every system field, `_time` included (the documentation)
    ("dataset = vendor_raw\n| filter _collector_name != null\n"
     "| comp count() as hits by src_ip\n| fields src_ip, hits\n",
     "from $src_ip via $_collector_name"),
    # a datamodel query adds `_time` alone
    ("datamodel dataset = x_raw\n| filter xdm.event.type = \"a\" and _insert_time != null\n"
     "| fields xdm.source.ipv4\n", "from $xdm.source.ipv4 at $_insert_time"),
])
def test_a_system_field_a_comp_dropped_or_a_datamodel_query_never_had_is_refused(q, text):
    assert _codes(LC.correlation_problems(_rule(q, alert_description=text)),
                  "ERR-CORR-TEMPLATE-UNRESOLVED")


def test_a_system_field_projected_after_a_comp_is_unproduced():
    q = ("dataset = vendor_raw\n| comp count() as hits by src_ip\n"
         "| fields src_ip, hits, _collector_name\n")
    hits = _codes(LC.correlation_problems(_rule(q)), "ERR-CORR-PROJECT-UNPRODUCED")
    assert len(hits) == 1 and "'_collector_name'" in hits[0]


def test_a_literal_dollar_word_warns_and_is_never_refused():
    doc = _rule(_TEMPLATE_Q, alert_description="Payload set $PATH and $HOME, spend over $5.")
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-TEMPLATE-UNRESOLVED")
    warned = _codes(LC.correlation_warnings(doc), "WARN-CORR-TEMPLATE-UNRESOLVED")
    assert len(warned) == 2 and any("$PATH" in w for w in warned)


def test_a_missing_name_in_the_drilldown_link_only_warns():
    doc = _rule(_TEMPLATE_Q, investigation_query_link=(
        'datamodel dataset = scan_raw | filter xdm.observer.name = "$xdm.observer.name"'))
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-TEMPLATE")
    warned = _codes(LC.correlation_warnings(doc), "WARN-CORR-TEMPLATE-UNRESOLVED")
    assert len(warned) == 1 and "investigation_query_link" in warned[0]


def test_an_unbounded_row_is_never_judged_for_its_text():
    doc = _rule("datamodel dataset = x_raw\n| filter xdm.event.type = \"a\"\n",
                alert_name="Anything $xdm.whatever.here")
    assert not LC.alert_template_problems(doc) and not LC.alert_template_warnings(doc)


def test_a_shorter_column_that_prefixes_a_substituted_one_warns():
    """The observed case: two dotted paths in the row, the longer going on at `_`, and the
    shorter one won. The message states the boundary it was narrowed to."""
    q = ("datamodel dataset = api_raw\n"
         "| fields xdm.event.operation, xdm.event.operation_sub_type\n")
    doc = _rule(q, alert_description="Operation $xdm.event.operation_sub_type")
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-TEMPLATE")
    warned = _codes(LC.correlation_warnings(doc), "WARN-CORR-TEMPLATE-PREFIX")
    assert len(warned) == 1 and "'xdm.event.operation'" in warned[0]
    assert "OBSERVED once" in warned[0] and "Plain names were observed the other way" in warned[0]
    assert "not established" in warned[0]


def test_a_dotted_prefix_ending_at_a_segment_boundary_warns_and_one_inside_a_word_does_not():
    """The boundary is a `.` or a `_` straight after the shorter path, as in the observed case."""
    seg = _rule("datamodel dataset = h_raw\n| fields xdm.source.host, xdm.source.host.hostname\n",
                alert_description="Host $xdm.source.host.hostname")
    word = _rule("datamodel dataset = h_raw\n| fields xdm.target.resource.name, "
                 "xdm.target.resource.names\n",
                 alert_description="Names $xdm.target.resource.names")
    assert _codes(LC.correlation_warnings(seg), "WARN-CORR-TEMPLATE-PREFIX")
    assert not _codes(LC.correlation_warnings(word), "WARN-CORR-TEMPLATE-PREFIX")


def test_a_plain_name_pair_is_silent_in_either_row_order_and_either_text():
    """Plain names were observed taking the LONGER name, so a plain pair is never reported, the
    suffix form included; the qualifier-first name stays silent too."""
    base = ("datamodel dataset = d_raw\n| comp values(tool) as tools by xdm.source.ipv4\n"
            "| alter {n} = arraystring(tools, \", \")\n| fields xdm.source.ipv4, {cols}\n")
    for n in ("tools_text", "text_tools"):
        for cols in (f"tools, {n}", f"{n}, tools"):
            for key in ("alert_name", "alert_description"):
                doc = _rule(base.format(n=n, cols=cols), **{key: f"Tool ${n}"})
                assert not LC.correlation_warnings(doc), (n, cols, key)
                assert not LC.correlation_problems(doc), (n, cols, key)


def test_the_observed_plain_case_is_pinned_silent():
    """The pack-building session's plain observation, under invented names: the shorter column
    EARLIER in the final row than `<name>_display`, the description substituting the longer one,
    which rendered the longer column's full value. Row order matches the dotted capture, so order
    alone does not decide, and the linter does not report it."""
    q = ("datamodel dataset = signin_raw\n"
         "| comp min(_time) as opened_at by xdm.source.ipv4\n"
         "| alter opened_at_display = format_timestamp(\"%Y-%m-%d %H:%M:%S UTC\", opened_at)\n"
         "| fields xdm.source.ipv4, opened_at, opened_at_display\n")
    doc = _rule(q, alert_description="First attempt at $opened_at_display from $xdm.source.ipv4")
    assert not _codes(LC.correlation_warnings(doc), "WARN-CORR-TEMPLATE-PREFIX")
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-TEMPLATE")


# --- the alert text: arrays and nulls -------------------------------------------------------

_ARRAY_Q = ("datamodel dataset = bank_raw\n"
            "| comp values(tool) as tools, count_distinct(xdm.source.user.username) as accounts "
            "by xdm.source.ipv4\n"
            "| fields xdm.source.ipv4, tools, accounts\n")


def test_an_array_in_the_alert_name_is_refused_with_the_display_column_fix():
    doc = _rule(_ARRAY_Q, alert_name="Sign-in from the tool $tools on $accounts accounts")
    hits = _codes(LC.correlation_problems(doc), "ERR-CORR-ARRAY-IN-NAME")
    assert len(hits) == 1 and "$tools" in hits[0] and "INVALID_VALUE" in hits[0]
    assert "text_tools = arraystring(tools" in hits[0] and "own `| alter` stage" in hits[0]
    assert "final `| fields`" in hits[0] and "arraymap(tools, to_string" in hits[0]


def test_a_number_in_the_name_and_a_joined_display_column_pass():
    q = _ARRAY_Q.replace("| fields xdm.source.ipv4, tools, accounts\n",
                         "| alter tool_list = arraystring(tools, \", \")\n"
                         "| fields xdm.source.ipv4, tools, accounts, tool_list\n")
    doc = _rule(q, alert_name="Sign-in from $tool_list on $accounts accounts")
    assert not LC.correlation_problems(doc) and not LC.correlation_warnings(doc)


def test_a_join_into_a_new_name_leaves_the_old_name_an_array():
    q = _ARRAY_Q.replace("| fields xdm.source.ipv4, tools, accounts\n",
                         "| alter tool_list = arraystring(tools, \", \")\n"
                         "| fields xdm.source.ipv4, tools, tool_list\n")
    assert _codes(LC.correlation_problems(_rule(q, alert_name="via $tools")),
                  "ERR-CORR-ARRAY-IN-NAME")


def test_an_in_place_join_clears_the_array_and_warns_as_a_same_stage_read():
    q = _ARRAY_Q.replace("| fields xdm.source.ipv4, tools, accounts\n",
                         "| alter tools = arraystring(tools, \", \")\n"
                         "| fields xdm.source.ipv4, tools\n")
    doc = _rule(q, alert_name="via $tools")
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-ARRAY-IN-NAME")
    warned = _codes(LC.correlation_warnings(doc), "WARN-CORR-SAME-STAGE-READ")
    assert len(warned) == 1 and "text_tools" in warned[0]


@pytest.mark.parametrize("q,name,refused", [
    ("datamodel dataset = h_raw\n| fields xdm.source.host.ipv4_addresses\n",
     "xdm.source.host.ipv4_addresses", True),
    ("datamodel dataset = h_raw\n| filter xdm.event.type = \"x\"\n",
     "xdm.source.host.ipv4_addresses", True),
    ("datamodel dataset = h_raw\n| comp values(a) as v, values(b) as w by k\n"
     "| alter pick = if(k = \"x\", v, \"none\")\n| fields k, pick\n", "pick", True),
    ("datamodel dataset = h_raw\n| comp values(a) as v by k\n"
     "| alter v_list = arraystring(v, \", \")\n"
     "| alter pick = if(k = \"x\", v_list, \"none\")\n| fields k, pick\n", "pick", False),
    ("dataset = h_raw\n| fields user_roles\n", "user_roles", False),
    ("datamodel dataset = h_raw\n| alter parts = split(xdm.source.user.username, \"@\")\n"
     "| fields parts\n", "parts", True),
])
def test_the_array_check_follows_the_column_kind(q, name, refused):
    hits = _codes(LC.correlation_problems(_rule(q, alert_name=f"x ${name}")),
                  "ERR-CORR-ARRAY-IN-NAME")
    assert bool(hits) == refused


@pytest.mark.parametrize("fn", ["to_string", "lowercase", "uppercase", "trim", "first", "max"])
def test_a_pass_through_function_keeps_a_scalar_and_abstains_over_an_array(fn):
    """Over a scalar these return a scalar. Over an array none of them is documented, so the
    kind is UNKNOWN, which no check refuses, rather than guessed to stay an array."""
    q = ("datamodel dataset = h_raw\n| comp values(xdm.source.user.username) as users, "
         f"count() as n by k\n| alter s = {fn}(n), a = {fn}(users)\n| fields k, users, s, a\n")
    fl = LC.column_flow(q)
    assert fl.kind("s") == LC.SCALAR and fl.kind("a") == LC.UNKNOWN
    assert not _codes(LC.correlation_problems(_rule(q, alert_name="$a on $k")),
                      "ERR-CORR-ARRAY-IN-NAME")


def test_an_array_in_the_description_warns_and_never_refuses():
    doc = _rule(_ARRAY_Q, alert_description="Tools $tools from $xdm.source.ipv4")
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-ARRAY")
    warned = _codes(LC.correlation_warnings(doc), "WARN-CORR-ARRAY-IN-DESCRIPTION")
    assert len(warned) == 1 and "$tools" in warned[0] and "['a', 'b']" in warned[0]


_ALT_Q = ("datamodel dataset = bank_raw\n"
          "| filter xdm.event.type = \"auth\" and "
          "(xdm.source.ipv4 != null or xdm.source.ipv6 != null)\n"
          "| comp count() as attempts by xdm.source.ipv4, xdm.source.ipv6\n"
          "| alter source_ip = coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))\n"
          "| fields xdm.source.ipv4, xdm.source.ipv6, attempts, source_ip\n")


@pytest.mark.parametrize("text", [
    "From $xdm.source.ipv4 $xdm.source.ipv6",           # both siblings, side by side
    "From $xdm.source.ipv4",                            # one member alone: NULL on IPv6 rows
])
def test_a_declared_alternative_substituted_warns_with_the_text_column_fix(text):
    warned = _codes(LC.correlation_warnings(_rule(_ALT_Q, alert_description=text)),
                    "WARN-CORR-NULL-ALTERNATIVE")
    assert len(warned) == 1
    # The fix is the combination that ignores empty strings (a model may pad with ""); the
    # unguarded form stays named as the one the editor accepted FIRST. 0.11.0: the editor has
    # since accepted the guarded form too (L7, the owner's paste of 2026-11-05), so the remedy
    # no longer calls its verdict unreported, as no page does.
    fix, record = warned[0].split("The unguarded", 1)
    assert "alter source_ip = " + _GUARDED in fix
    assert "coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))" in record
    assert "editor accepted first" in record
    assert "not reported" not in fix and "correlation editor accepted it (OBSERVED" in fix


def test_both_siblings_in_the_text_declare_them_without_a_filter():
    q = ("datamodel dataset = d_raw\n| fields xdm.target.ipv4, xdm.target.ipv6\n")
    doc = _rule(q, alert_name="To $xdm.target.ipv4 / $xdm.target.ipv6")
    assert _codes(LC.correlation_warnings(doc), "WARN-CORR-NULL-ALTERNATIVE")
    single = _rule(q, alert_name="To $xdm.target.ipv4")
    assert not _codes(LC.correlation_warnings(single), "WARN-CORR-NULL-ALTERNATIVE"), (
        "nothing declares the pair: no lint claims to know which fields are null")


def test_the_text_column_and_unrelated_alternatives_are_silent():
    assert not _codes(LC.correlation_warnings(_rule(_ALT_Q, alert_name="From $source_ip")),
                      "WARN-CORR-NULL-ALTERNATIVE")
    q = ("datamodel dataset = d_raw\n"
         "| filter xdm.source.user.username != null or xdm.source.host.hostname != null\n"
         "| fields xdm.source.user.username, xdm.source.host.hostname\n")
    doc = _rule(q, alert_name="$xdm.source.user.username on $xdm.source.host.hostname")
    assert not _codes(LC.correlation_warnings(doc), "WARN-CORR-NULL-ALTERNATIVE"), (
        "at least one of two different things is not one of two alternatives")


# The description states the value and never points the reader at a field. The pack-building
# session shipped "Where account_signed_in is true, treat it as taken over" and then replaced it
# with a text column built in its own stage and substituted. Invented names and values below.

_DECISION_Q = ("datamodel dataset = bank_raw\n"
               "| comp count() as attempts, values(xdm.source.user.username) as accounts "
               "by xdm.source.ipv4, xdm.source.ipv6\n"
               "| alter account_signed_in = if(attempts > 9, true, false)\n"
               "| alter text_outcome = if(account_signed_in = true, \"an account signed in\", "
               "\"no account signed in\")\n"
               "| fields xdm.source.ipv4, xdm.source.ipv6, attempts, accounts, "
               "account_signed_in, text_outcome\n")


@pytest.mark.parametrize("text", [
    "Where account_signed_in is true, treat the account as taken over.",
    "If account_signed_in = true the account was used afterwards.",
    "Treat it as taken over when ACCOUNT_SIGNED_IN equals true.",
])
def test_a_condition_stated_on_a_column_instead_of_its_value_warns(text):
    for key in ("alert_description", "alert_name"):
        warned = _codes(LC.correlation_warnings(_rule(_DECISION_Q, **{key: text})),
                        "WARN-CORR-TEXT-POINTS-AT-FIELD")
        assert len(warned) == 1 and key in warned[0]
        assert "text_account_signed_in = if(account_signed_in = true" in warned[0]
        assert "placeholders for an illustration" in warned[0]
        assert "exactly that change" not in warned[0], (
            "the session's change had this shape; the code in the message is not its code")
    problems = LC.correlation_problems(_rule(_DECISION_Q, alert_description=text))
    assert not [p for p in problems if "POINTS-AT-FIELD" in p], "a warning, never a refusal"


@pytest.mark.parametrize("text", [
    "From $xdm.source.ipv4: $text_outcome after $attempts attempts.",       # the value, stated
    "The field account_signed_in is $account_signed_in.",                   # a value follows
    "The accounts tried are listed in the accounts field.",                 # no underscore
    "Where account_list is empty, nothing was tried.",                     # not a column made
    "Every attempt is counted; attempts is the total.",                     # an English word
    "Signed in where xdm.source.ipv4 is 192.0.2.10.",                       # an xdm path
])
def test_a_stated_value_or_a_word_that_is_not_a_condition_on_a_column_is_silent(text):
    assert not _codes(LC.correlation_warnings(_rule(_DECISION_Q, alert_description=text)),
                      "WARN-CORR-TEXT-POINTS-AT-FIELD")


def test_the_points_at_field_check_abstains_when_the_model_cannot_read_the_query(
        monkeypatch, fresh_flow_cache):
    monkeypatch.setattr(LC, "_lexical_ambiguity", lambda q: "forced for the test")
    doc = _rule(_DECISION_Q, alert_description="Where account_signed_in is true, act.")
    assert not _codes(LC.correlation_warnings(doc), "WARN-CORR-TEXT-POINTS-AT-FIELD")


# --- the correlation editor -----------------------------------------------------------------

@pytest.mark.parametrize("q,how,label", [
    ("datamodel dataset = d | comp values(client) as xdm.source.application.name by k",
     "comp", "OBSERVED"),
    ("datamodel dataset = d | comp values(client) as `xdm.source.application.name` by k",
     "comp", "REASONED"),
    ("datamodel dataset = d | alter xdm.target.user.username = lowercase(xdm.source.user.username)",
     "alter", "OBSERVED"),
    ("datamodel dataset = d | fields xdm.source.ipv4 as xdm.target.ipv4", "fields", "REASONED"),
    ("datamodel dataset = d | windowcomp count() by k as xdm.event.duration", "windowcomp",
     "REASONED"),
])
def test_an_xdm_write_in_a_datamodel_correlation_is_refused_and_labelled(q, how, label):
    hits = _codes(LC.correlation_problems(_rule(q)), "ERR-CORR-XDM-WRITE")
    assert len(hits) == 1 and how in hits[0] and label in hits[0]
    assert "alert_fields" in hits[0]


def test_an_xdm_name_read_unchanged_or_written_on_a_raw_dataset_is_not_refused():
    read = ("datamodel dataset = d | comp count() as n by xdm.source.ipv4\n"
            "| alter source_ip = to_string(xdm.source.ipv4)\n| fields xdm.source.ipv4, n, "
            "source_ip")
    raw = "dataset = r | alter xdm.source.user.username = user"
    for q in (read, raw):
        assert not _codes(LC.correlation_problems(_rule(q)), "ERR-CORR-XDM-WRITE")


def test_a_read_of_a_sibling_the_same_alter_introduces_is_refused():
    q = ("datamodel dataset = d | alter a = lowercase(xdm.source.user.username), "
         "c = concat(a, \"!\")")
    hits = _codes(LC.correlation_problems(_rule(q)), "ERR-CORR-SAME-STAGE-READ")
    assert len(hits) == 1 and "'c'" in hits[0] and "'a'" in hits[0] and "REASONED" in hits[0]


def test_a_sibling_on_a_raw_row_nobody_named_is_never_refused():
    q = "dataset = r | alter a = lower(b), c = concat(a, \"!\")"
    assert not _codes(LC.correlation_problems(_rule(q)), "ERR-CORR-SAME-STAGE-READ")


def test_a_sibling_after_a_union_with_a_raw_dataset_is_never_refused():
    """A union brings that dataset's own columns, so on a datamodel row too a bare name nobody
    has named may exist after it: the sibling read is unknown, never refused, and the self-read
    beside it only warns."""
    q = ("datamodel dataset = x_raw\n| union other_raw\n"
         "| alter a = lowercase(a), b = concat(a, \"!\")\n| filter b != null")
    assert not _codes(LC.correlation_problems(_rule(q)), "ERR-CORR-SAME-STAGE-READ")
    shapes = {(r.target, r.name): r.shape for r in LC.column_flow(q).same_stage_detail}
    assert shapes == {("a", "a"): "self", ("b", "a"): "sibling-unknown"}
    assert len(_codes(LC.correlation_warnings(_rule(q)), "WARN-CORR-SAME-STAGE-READ")) == 1


@pytest.mark.parametrize("q,count", [
    ("datamodel dataset = d | comp values(t) as traffic by k "
     "| alter traffic = arraystring(traffic, \" and \")", 1),
    ("datamodel dataset = d | comp values(t) as traffic, values(c) as clients by k "
     "| alter traffic = arraystring(traffic, \" and \"), clients = arraystring(clients, \", \")",
     2),
    ("datamodel dataset = d | alter a = xdm.source.user.username "
     "| alter a = lowercase(a), c = a", 2),
])
def test_a_self_read_or_a_reassigned_sibling_warns_and_never_refuses(q, count):
    doc = _rule(q)
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-SAME-STAGE-READ")
    assert len(_codes(LC.correlation_warnings(doc), "WARN-CORR-SAME-STAGE-READ")) == count


def test_the_rejected_shape_is_refused_and_its_rewrite_is_clean():
    """Invented values in the shapes the pack-building session reports the editor marked, and the
    rewrite it reports the editor accepted. The rewrite is the guard against wrong advice: zero
    findings."""
    rejected = _rule(
        "datamodel dataset = bank_raw\n| filter xdm.event.type = \"auth\"\n"
        "| comp values(xdm.source.user.username) as xdm.source.user.username, "
        "values(client) as xdm.source.application.name, values(t) as traffic "
        "by xdm.event.type, xdm.source.ipv4, xdm.source.ipv6\n"
        "| alter xdm.target.user.username = arrayindex(traffic, 0), "
        "traffic = arraystring(traffic, \" and \")\n"
        "| fields xdm.event.type, xdm.source.ipv4, xdm.source.ipv6, traffic\n")
    problems = LC.correlation_problems(rejected)
    assert len(_codes(problems, "ERR-CORR-XDM-WRITE")) == 3
    clean = _rule(
        "datamodel dataset = bank_raw\n| filter xdm.event.type = \"auth\"\n"
        "| comp values(xdm.source.user.username) as source_usernames, "
        "values(client) as clients, values(t) as traffic_kinds "
        "by xdm.event.type, xdm.source.ipv4, xdm.source.ipv6\n"
        "| alter client_list = arraystring(clients, \", \"), "
        "traffic = arraystring(traffic_kinds, \" and \"), "
        "source_ip = coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))\n"
        "| fields xdm.event.type, xdm.source.ipv4, xdm.source.ipv6, source_usernames, clients, "
        "client_list, traffic, source_ip\n",
        alert_name="Sign-in through $client_list from $source_ip",
        alert_description="Accounts $source_usernames, traffic $traffic.")
    assert not LC.correlation_problems(clean)
    assert _codes(LC.correlation_warnings(clean), "WARN-CORR-ARRAY-IN-DESCRIPTION")
    assert len(LC.correlation_warnings(clean)) == 1


def test_the_new_refusals_reach_the_gate_and_the_warnings_never_do():
    """Refusals travel through `correlation_problems`, which a caller treats as refusing; the
    warnings only through `correlation_warnings`, and never the other way round."""
    doc = _rule(_ARRAY_Q, alert_name="via $tools", alert_description="from $tools")
    problems, warnings = LC.correlation_problems(doc), LC.correlation_warnings(doc)
    assert all(not p.startswith("WARN-") for p in problems)
    assert all(w.startswith("WARN-CORR-") for w in warnings)
    assert _codes(problems, "ERR-CORR-ARRAY-IN-NAME")


def test_the_new_checks_say_nothing_on_a_query_the_model_abstains_on():
    q = ("datamodel dataset = d | filter a = \"x\\\\\"y\" "
         "| comp values(t) as xdm.source.application.name by k | fields k, gone")
    assert LC.column_flow(q).error
    doc = _rule(q, alert_name="$xdm.source.application.name $gone")
    for fn in (LC.projection_problems, LC.alert_template_problems, LC.alert_text_problems,
               LC.editor_problems, LC.alert_template_warnings, LC.alert_text_warnings,
               LC.editor_warnings):
        assert fn(doc) == [], fn.__name__


# --- A47: the USER artifact by value lineage ------------------------------------------------

_USER_MODEL = {"bank_raw": {"xdm.source.user.username", "xdm.source.ipv4", "xdm.event.type",
                            "xdm.event.outcome"}}


def _user(query, fields=None):
    return {"name": "r", "mapping_strategy": "CUSTOM", "xql_query": query,
            "alert_fields": fields or {"event_type": "xdm.event.type"}}


def _user_notes(doc):
    return [p for p in LC.alert_mapping_problems(doc, _USER_MODEL)
            if "USER grouping artifact" in p]


_SPRAY_Q = ("datamodel dataset = bank_raw\n"
            "| alter got_in = if(xdm.event.outcome = \"SUCCESS\", xdm.source.user.username, "
            "null)\n"
            "| comp values(xdm.source.user.username) as accounts_attempted, "
            "values(got_in) as accounts_of_concern, count() as attempts by xdm.source.ipv4\n"
            "| alter accounts_mapped = if(array_length(accounts_of_concern) > 0, "
            "accounts_of_concern, accounts_attempted)\n"
            "| fields xdm.source.ipv4, accounts_attempted, accounts_of_concern, attempts, "
            "accounts_mapped\n")


def test_a_one_to_one_key_mapped_literally_is_silent():
    q = ("datamodel dataset = bank_raw\n| comp count() as fails by xdm.source.user.username\n"
         "| fields xdm.source.user.username, fails\n")
    assert not _user_notes(_user(q, {"actor_effective_username": "xdm.source.user.username"}))


@pytest.mark.parametrize("column", ["accounts_mapped", "accounts_of_concern",
                                    "accounts_attempted"])
def test_a_computed_column_carrying_the_account_satisfies_the_user_artifact(column):
    assert not _user_notes(_user(_SPRAY_Q, {"actor_effective_username": column}))


def test_carried_but_unmapped_names_the_column_and_never_the_by_clause():
    notes = _user_notes(_user(_SPRAY_Q))
    assert len(notes) == 1 and "accounts_attempted" in notes[0]
    assert "full set" in notes[0] and "splitting the group" in notes[0]
    assert "by clause" not in notes[0] and "`by`" not in notes[0]


def test_an_unmapped_by_key_account_gets_the_literal_map_fix():
    q = ("datamodel dataset = bank_raw\n| comp count() as fails by xdm.source.user.username\n"
         "| fields xdm.source.user.username, fails\n")
    notes = _user_notes(_user(q))
    assert len(notes) == 1
    assert "-> 'xdm.source.user.username'" in notes[0] and "by clause" not in notes[0]


def test_a_count_or_a_joined_text_of_accounts_is_not_an_account():
    q = ("datamodel dataset = bank_raw\n"
         "| comp count_distinct(xdm.source.user.username) as accounts, "
         "values(xdm.source.user.username) as names by xdm.source.ipv4\n"
         "| alter account_list = arraystring(names, \", \")\n"
         "| fields xdm.source.ipv4, accounts, account_list\n")
    counted = _user_notes(_user(q))
    assert len(counted) == 1 and "only through a count, a test or text" in counted[0]
    for column in ("accounts", "account_list"):
        mapped = _user_notes(_user(q, {"actor_effective_username": column}))
        assert len(mapped) == 1 and "carries no user identity" in mapped[0], column


def test_a_condition_operand_is_not_carried():
    q = ("datamodel dataset = bank_raw\n"
         "| alter named = if(xdm.source.user.username != null, \"yes\", \"no\")\n"
         "| comp values(named) as named_flags, count() as n by xdm.source.ipv4\n"
         "| fields xdm.source.ipv4, named_flags, n\n")
    notes = _user_notes(_user(q, {"actor_effective_username": "named_flags"}))
    assert len(notes) == 1 and "carries no user identity" in notes[0]


@pytest.mark.parametrize("q,how", [
    ("datamodel dataset = bank_raw\n| comp count() as n by xdm.source.ipv4\n"
     "| fields xdm.source.ipv4, n\n", "values(<path>) as <name>"),
    ("datamodel dataset = bank_raw\n| fields xdm.source.ipv4, xdm.event.type\n",
     "final `| fields`"),
])
def test_nothing_carried_still_emits_none_and_never_points_at_the_by_clause(q, how):
    notes = _user_notes(_user(q))
    assert len(notes) == 1 and "emits none" in notes[0] and how in notes[0]
    assert "by clause" not in notes[0] and "`by`" not in notes[0]


def test_a_mapped_column_the_query_does_not_emit_is_a22_not_elsewhere():
    q = "datamodel dataset = bank_raw\n| comp count() as n by xdm.source.ipv4\n| fields n\n"
    doc = _user(q, {"actor_effective_username": "xdm.source.user.username"})
    problems = LC.alert_mapping_problems(doc, _USER_MODEL)
    assert any("does not emit" in p for p in problems)
    assert not any("carries no user identity" in p for p in problems)


def test_an_unreadable_row_falls_back_to_the_literal_user_check():
    q = ("datamodel dataset = bank_raw\n| comp count() as n by xdm.source.ipv4\n"
         "| join (dataset = owners | fields xdm.source.ipv4, owner) as o o.xdm.source.ipv4 = "
         "xdm.source.ipv4\n")
    notes = _user_notes(_user(q, {"actor_effective_username": "owner"}))
    assert len(notes) == 1 and "nothing maps it" in notes[0]


# --- A47: the IP artifact by type, under its own key, and both address families -------------

_IP_MODEL = {"auth_raw": {"xdm.source.user.username", "xdm.source.ipv4", "xdm.source.ipv6",
                          "xdm.target.ipv4", "xdm.event.type"}}
_IP_Q = ("datamodel dataset = auth_raw\n"
         "| comp count() as fails, values(xdm.source.ipv4) as callers, "
         "count_distinct(xdm.source.ipv4) as distinct_callers "
         "by xdm.source.user.username, xdm.source.ipv4, xdm.target.ipv4\n"
         "| alter tested = if(xdm.source.ipv4 != null, \"y\", \"n\"), "
         "caller_list = arraystring(callers, \", \")\n"
         "| fields xdm.source.user.username, xdm.source.ipv4, xdm.target.ipv4, fails, callers, "
         "distinct_callers, tested, caller_list\n")


def _ip(fields, model=None, query=_IP_Q):
    doc = _user(query, dict({"actor_effective_username": "xdm.source.user.username"}, **fields))
    return [p for p in LC.alert_mapping_problems(doc, model or _IP_MODEL)
            if "IP grouping artifact" in p]


@pytest.mark.parametrize("value", ["xdm.source.ipv4", "xdm.target.ipv4", "callers"])
def test_any_ipv4_typed_column_under_remote_ip_fills_the_ip_artifact(value):
    assert not _ip({"action_remote_ip": value})


@pytest.mark.parametrize("fields", [
    {"action_local_ip": "xdm.target.ipv4"},                 # the right value, the wrong key
    {"action_remote_ip": "distinct_callers"},              # a count of addresses
    {"action_remote_ip": "tested"},                        # a test on one
    {"action_remote_ip": "caller_list"},                   # text joined from them
])
def test_a_wrong_key_a_count_a_test_or_a_joined_text_does_not(fields):
    assert _ip(fields)


def test_a_path_the_model_does_not_assign_does_not_fill_it():
    model = {"auth_raw": _IP_MODEL["auth_raw"] - {"xdm.source.ipv4"}}
    assert _ip({"action_remote_ip": "xdm.source.ipv4"}, model)


def test_the_ip_remedy_never_offers_a_padded_auto_map_path():
    padded = {"auth_raw": _Fields(_IP_MODEL["auth_raw"] | {"xdm.target.host.ipv4_addresses"},
                                  {"xdm.target.ipv4": _PAD,
                                   "xdm.target.host.ipv4_addresses": {"values": [], "open": True}})}
    notes = _ip({}, padded)
    assert len(notes) == 1 and "xdm.source.ipv4" in notes[0]
    assert "'xdm.target.ipv4'" not in notes[0].split("emits")[-1], (
        "a path the model only ever pads is not a candidate")
    plain = _ip({})
    assert "writes empty" in plain[0], "without facts, a target path is offered with its caveat"


def test_an_ipv6_capable_value_in_remote_ip_is_noted_without_a_map():
    q = ("datamodel dataset = auth_raw\n| comp count() as n by xdm.source.ipv4, xdm.source.ipv6\n"
         "| alter source_ip = coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))\n"
         "| fields xdm.source.ipv4, xdm.source.ipv6, n, source_ip\n")
    for fields in ({"action_remote_ip": "source_ip"},
                   {"action_remote_ip": ["xdm.source.ipv4", "xdm.source.ipv6"]},
                   {"action_remote_ip": "xdm.source.ipv6"}):
        notes = [p for p in LC.alert_mapping_problems(_user(q, fields))
                 if p.startswith("INFO-CORR-IPV6-IN-REMOTE-IP")]
        assert len(notes) == 1 and "action_remote_ip_v6" in notes[0], fields
        assert "candidate" not in notes[0] and "groups on it has not been observed" in notes[0]


def _families(fields, model=None):
    q = ("datamodel dataset = auth_raw\n"
         "| comp count() as n by xdm.source.ipv4, xdm.source.ipv6, xdm.target.ipv4\n"
         "| fields xdm.source.ipv4, xdm.source.ipv6, xdm.target.ipv4, n\n")
    return [p for p in LC.alert_mapping_problems(_user(q, fields), model or _IP_MODEL)
            if p.startswith("INFO-CORR-BOTH-IP-FAMILIES")]


def test_an_ipv4_address_with_no_ipv6_twin_is_noted_per_key():
    notes = _families({"action_local_ip": "xdm.source.ipv4", "action_remote_ip": "xdm.source.ipv4"})
    assert len(notes) == 2
    assert any("'action_local_ip_v6'" in n for n in notes)
    assert all("xdm.source.ipv6" in n and "OBSERVED" in n for n in notes)
    assert all("is the confirmed key" in n and "candidate" not in n for n in notes), (
        "an IPv6 alert filled both _v6 keys end to end, so no notice calls them candidates")


def test_both_families_mapped_or_a_model_with_no_ipv6_is_silent():
    both = {"action_local_ip": "xdm.source.ipv4", "action_remote_ip": "xdm.source.ipv4",
            "action_local_ip_v6": "xdm.source.ipv6", "action_remote_ip_v6": "xdm.source.ipv6"}
    assert not _families(both)
    no_v6 = {"auth_raw": _IP_MODEL["auth_raw"] - {"xdm.source.ipv6"}}
    assert not _families({"action_remote_ip": "xdm.source.ipv4"}, no_v6)
    padded = {"auth_raw": _Fields(_IP_MODEL["auth_raw"], {"xdm.source.ipv6": _PAD})}
    assert not _families({"action_remote_ip": "xdm.source.ipv4"}, padded)


def test_a_target_address_needs_its_own_twin():
    notes = _families({"action_remote_ip": "xdm.target.ipv4"},
                      {"auth_raw": _IP_MODEL["auth_raw"] | {"xdm.target.ipv6"}})
    mapped = [n for n in notes if "alert_fields maps" in n]
    assert len(mapped) == 1 and "xdm.target.ipv6" in mapped[0]
    # The query groups on the target address too, so the group arm names the same gap.
    assert [n for n in notes if "groups by" in n and "xdm.target.ipv6" in n]


# The both-families law's consequences for the query itself: a key, a group and a presence
# filter on the IPv4 field alone each lose IPv6 sources. Reported by the pack-building session
# after its own sweep; the key and group halves are REASONED, and say so.

_BOTH_MAPPED = {"action_local_ip": "xdm.source.ipv4", "action_remote_ip": "xdm.source.ipv4",
                "action_local_ip_v6": "xdm.source.ipv6",
                "action_remote_ip_v6": "xdm.source.ipv6"}


#: A model that FILLS the IPv6 field where the source sent one and pads it with "" where it did
#: not (open, with the pad among its constants), and one that only pads it.
_FILL_PAD_MODEL = {"auth_raw": _Fields(_IP_MODEL["auth_raw"],
                                       {"xdm.source.ipv4": {"values": ["", None], "open": True},
                                        "xdm.source.ipv6": {"values": ["", None], "open": True}})}
_PAD_ONLY_MODEL = {"auth_raw": _Fields(_IP_MODEL["auth_raw"], {"xdm.source.ipv6": _PAD})}


def _query_families(q, sup, model=None, enabled=True):
    doc = _user(q, _BOTH_MAPPED)
    doc["suppression_fields"] = sup
    if enabled is not None:
        doc["suppression_enabled"] = enabled
    return [p for p in LC.alert_mapping_problems(doc, model or _IP_MODEL)
            if p.startswith("INFO-CORR-BOTH-IP-FAMILIES")]


def test_a_key_a_group_and_a_presence_filter_on_ipv4_alone_are_each_noted():
    q = ("datamodel dataset = auth_raw\n"
         "| filter xdm.source.ipv4 != null and xdm.source.ipv4 != \"\"\n"
         "| comp count() as n by xdm.source.ipv4, xdm.source.user.username\n"
         "| fields xdm.source.ipv4, xdm.source.user.username, n\n")
    notes = _query_families(q, ["xdm.source.ipv4", "xdm.source.user.username"])
    assert len(notes) == 3
    assert sum("suppression_fields" in n for n in notes) == 1
    assert sum("groups by" in n for n in notes) == 1
    assert sum("for presence" in n and "line 2" in n for n in notes) == 1
    assert all("REASONED" in n and "xdm.source.ipv6" in n for n in notes)
    assert not any(n.startswith("ERR") for n in LC.correlation_problems(_user(q, _BOTH_MAPPED)))


def test_the_presence_fix_guards_both_halves_against_the_pad():
    """On a model that fills the IPv6 field and pads it with "" where the source sent none, a
    bare `xdm.source.ipv6 != null` is true on every record that pad survives on, so the fix
    tests both halves for the empty string, the IPv6 half through to_string(), and says the
    form is REASONED."""
    q = ("datamodel dataset = auth_raw\n| filter xdm.source.ipv4 != null\n"
         "| fields xdm.source.ipv4, xdm.source.ipv6, xdm.source.user.username\n")
    notes = [n for n in _query_families(q, ["xdm.source.user.username"])
             if "for presence" in n]
    assert len(notes) == 1
    assert ('((xdm.source.ipv4 != null and xdm.source.ipv4 != "") or '
            '(xdm.source.ipv6 != null and to_string(xdm.source.ipv6) != ""))') in notes[0]
    assert "REASONED" in notes[0] and "unmeasured" in notes[0]


def test_the_guarded_presence_filter_is_silent_and_refused_by_nothing():
    q = ("datamodel dataset = auth_raw\n"
         "| filter ((xdm.source.ipv4 != null and xdm.source.ipv4 != \"\") or "
         "(xdm.source.ipv6 != null and to_string(xdm.source.ipv6) != \"\"))\n"
         "| fields xdm.source.ipv4, xdm.source.ipv6, xdm.source.user.username\n")
    for model in (_IP_MODEL, _FILL_PAD_MODEL, _PAD_ONLY_MODEL):
        assert not _query_families(q, ["xdm.source.user.username"], model)
        doc = _user(q, _BOTH_MAPPED)
        assert not LC.vocabulary_problems(doc, model)
        assert not [p for p in LC.correlation_problems(doc, model) if p.startswith("ERR")]


def test_both_families_in_the_key_the_group_and_the_filter_are_silent():
    q = ("datamodel dataset = auth_raw\n"
         "| filter ((xdm.source.ipv4 != null and xdm.source.ipv4 != \"\") or "
         "xdm.source.ipv6 != null)\n"
         "| comp count() as n by xdm.source.ipv4, xdm.source.ipv6, xdm.source.user.username\n"
         "| fields xdm.source.ipv4, xdm.source.ipv6, xdm.source.user.username, n\n")
    assert not _query_families(q, ["xdm.source.ipv4", "xdm.source.ipv6",
                                   "xdm.source.user.username"])


def test_one_text_column_built_from_both_families_satisfies_the_key_and_the_group():
    q = ("datamodel dataset = auth_raw\n"
         "| alter source_ip = coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))\n"
         "| comp count() as n by source_ip, xdm.source.ipv4, xdm.source.ipv6\n"
         "| fields source_ip, xdm.source.ipv4, xdm.source.ipv6, n\n")
    assert not _query_families(q, ["source_ip"])


def test_the_query_arms_are_silent_where_the_model_assigns_no_ipv6():
    q = ("datamodel dataset = auth_raw\n| filter xdm.source.ipv4 != null\n"
         "| comp count() as n by xdm.source.ipv4\n| fields xdm.source.ipv4, n\n")
    no_v6 = {"auth_raw": _IP_MODEL["auth_raw"] - {"xdm.source.ipv6"}}
    assert not _query_families(q, ["xdm.source.ipv4"], no_v6)
    padded = {"auth_raw": _Fields(_IP_MODEL["auth_raw"], {"xdm.source.ipv6": _PAD})}
    assert not _query_families(q, ["xdm.source.ipv4"], padded)
    assert len(_query_families(q, ["xdm.source.ipv4"])) == 3


def test_the_key_arm_reads_the_key_as_every_other_a41_path_does():
    """Only where suppression is enabled, and a string key split into fields, never iterated a
    character at a time: the key `_suppression_key` reads, which every other A41 path uses."""
    q = ("datamodel dataset = auth_raw\n"
         "| fields xdm.source.ipv4, xdm.source.ipv6, xdm.source.user.username\n")
    key = ["xdm.source.ipv4", "xdm.source.user.username"]
    assert len(_query_families(q, key)) == 1
    assert not _query_families(q, key, enabled=None)
    assert not _query_families(q, key, enabled=False)
    as_text = _query_families(q, "xdm.source.ipv4|xdm.source.user.username")
    assert len(as_text) == 1 and "['xdm.source.ipv4', 'xdm.source.user.username']" in as_text[0]


def test_the_query_arms_abstain_when_the_model_cannot_read_the_query(monkeypatch,
                                                                     fresh_flow_cache):
    q = ("datamodel dataset = auth_raw\n| filter xdm.source.ipv4 != null\n"
         "| comp count() as n by xdm.source.ipv4\n| fields xdm.source.ipv4, n\n")
    monkeypatch.setattr(LC, "_lexical_ambiguity", lambda q: "forced for the test")
    assert not _query_families(q, ["xdm.source.ipv4"])


# The fourth query arm: a rule that LISTS or COUNTS addresses while grouped on something else.
# values() of the IPv4 field holds no IPv6 address and count_distinct() of it counts none, so a
# threshold or a list in the text never sees an IPv6 source however the rule maps its addresses.
# Reported by the pack-building session, which swept its own rules for it.

_GUARDED = ('coalesce(if(to_string(xdm.source.ipv4) != "", to_string(xdm.source.ipv4), null), '
            'if(to_string(xdm.source.ipv6) != "", to_string(xdm.source.ipv6), null))')
_G4 = 'if(to_string(xdm.source.ipv4) != "", to_string(xdm.source.ipv4), null)'
_G6 = 'if(to_string(xdm.source.ipv6) != "", to_string(xdm.source.ipv6), null)'


def _aggregates(q, model=None):
    return [n for n in _query_families(q, ["xdm.source.user.username"], model)
            if "comp on query line" in n]


@pytest.mark.parametrize("agg,kind", [
    ("values(xdm.source.ipv4) as source_addresses", "lists"),
    ("list(xdm.source.ipv4) as source_addresses", "lists"),
    ("count_distinct(xdm.source.ipv4) as distinct_ips", "counts"),
    ("count(xdm.source.ipv4) as with_address", "counts"),
    ("approx_count(xdm.source.ipv4) as distinct_ips", "counts"),
])
def test_an_ipv4_list_or_count_in_a_comp_grouped_elsewhere_is_noted(agg, kind):
    q = ("datamodel dataset = auth_raw\n"
         f"| comp count() as n, {agg} by xdm.source.user.username\n"
         "| fields xdm.source.user.username, n\n")
    notes = _aggregates(q)
    assert len(notes) == 1 and f"{kind} xdm.source.ipv4" in notes[0]
    assert "REASONED" in notes[0] and "xdm.source.ipv6" in notes[0]
    assert _GUARDED in notes[0], "the fix offers the combination that ignores empty strings"
    assert _G4 in notes[0] and "values(<v4>) and values(<v6>)" in notes[0], (
        "the per-family arrays are guarded too: a bare values() holds the pad")
    assert "values(xdm.source.ipv4) and values(xdm.source.ipv6) beside it" not in notes[0]


def test_per_family_arrays_and_a_count_over_a_combined_column_are_silent():
    """The pattern the pack-building session installed and pre-flighted: a combined column in
    its own stage before the comp, the count pointed at it, per-family arrays for the mapping."""
    q = ("datamodel dataset = auth_raw\n"
         f"| alter source_address_any = {_GUARDED}\n"
         "| comp count_distinct(source_address_any) as distinct_ips, "
         "values(source_address_any) as source_addresses, values(xdm.source.ipv4) as source_ipv4s, "
         "values(xdm.source.ipv6) as source_ipv6s by xdm.source.user.username\n"
         "| fields xdm.source.user.username, distinct_ips, source_addresses, source_ipv4s, "
         "source_ipv6s\n")
    assert not _aggregates(q)
    assert not [n for n in LC.correlation_problems(_user(q, _BOTH_MAPPED)) if n.startswith("ERR")]


def test_guarded_per_family_arrays_map_both_families_and_every_arm_is_silent():
    """The per-family arrays carry the same "" exposure as the unguarded combination, so the
    pages give them guarded, from columns built in the combined column's own stage. That form
    must satisfy every arm the bare one did: the aggregate arm, A47's IP artifact through the
    value lineage, the same-stage rule and the refusals."""
    q = ("datamodel dataset = auth_raw\n"
         f"| alter source_address_any = {_GUARDED}, source_ipv4_text = {_G4}, "
         f"source_ipv6_text = {_G6}\n"
         "| comp count_distinct(source_address_any) as distinct_ips, "
         "values(source_address_any) as source_addresses, values(source_ipv4_text) as "
         "source_ipv4s, values(source_ipv6_text) as source_ipv6s by xdm.source.user.username\n"
         "| filter distinct_ips >= 3\n"
         "| fields xdm.source.user.username, distinct_ips, source_addresses, source_ipv4s, "
         "source_ipv6s\n")
    fl = LC.column_flow(q)
    assert fl.lineage("source_ipv4s") == {"xdm.source.ipv4"}
    assert fl.lineage("source_ipv6s") == {"xdm.source.ipv6"}
    doc = _user(q, {"actor_effective_username": "xdm.source.user.username",
                    "action_remote_ip": "source_ipv4s", "action_remote_ip_v6": "source_ipv6s"})
    for model in (_IP_MODEL, _FILL_PAD_MODEL):
        assert not LC.alert_mapping_problems(doc, model)
        assert not [p for p in LC.correlation_problems(doc, model) if p.startswith("ERR")]
    assert not _codes(LC.correlation_warnings(doc, _FILL_PAD_MODEL), "WARN-CORR-SAME-STAGE-READ")


# A twin in the comp answers the MAPPING; a threshold that reads the IPv4 aggregate alone still
# counts one family. The probe the review found silent, and the forms that do read both.
_TWIN_COMP = ("datamodel dataset = auth_raw\n"
              "| comp count_distinct(xdm.source.ipv4) as v4n, count_distinct(xdm.source.ipv6) as "
              "v6n, values(xdm.source.ipv4) as v4s, values(xdm.source.ipv6) as v6s "
              "by xdm.source.user.username\n")
_TWIN_FIELDS = "| fields xdm.source.user.username, v4n, v6n, v4s, v6s\n"


@pytest.mark.parametrize("tail,reads", [
    ("| filter v4n >= 3\n", "through count_distinct() as v4n"),
    ("| filter array_length(v4s) >= 3\n", "through values() as v4s"),
    ("| alter seen = v4n\n| filter seen >= 3\n", "through a column built on"),
])
def test_a_threshold_reading_the_ipv4_aggregate_alone_is_noted_beside_its_twin(tail, reads):
    notes = _aggregates(_TWIN_COMP + tail + _TWIN_FIELDS)
    assert len(notes) == 1, notes
    assert "the filter on query line" in notes[0] and reads in notes[0]
    assert "REASONED" in notes[0] and "xdm.source.ipv6" in notes[0]
    if "v4n" in tail:
        assert "add(v4n, v6n)" in notes[0], "the fix names the twin the comp already holds"


@pytest.mark.parametrize("tail", [
    "| filter add(v4n, v6n) >= 3\n",
    "| filter v4n >= 3 or v6n >= 3\n",
    "| alter total = add(v4n, v6n)\n| filter total >= 3\n",
    "| filter xdm.source.user.username != null\n",
])
def test_a_threshold_reading_both_families_or_no_address_is_silent(tail):
    assert not _aggregates(_TWIN_COMP + tail + _TWIN_FIELDS)


def test_the_threshold_arm_is_silent_where_the_model_only_pads_ipv6():
    q = _TWIN_COMP + "| filter v4n >= 3\n" + _TWIN_FIELDS
    assert not _aggregates(q, _PAD_ONLY_MODEL)
    assert len(_aggregates(q, _FILL_PAD_MODEL)) == 1


def test_an_ipv6_list_does_not_answer_an_ipv4_count():
    """The per-family arrays satisfy the mapping, and the count the threshold reads still sees
    one family: exactly the gap the session found after its mapping sweep."""
    q = ("datamodel dataset = auth_raw\n"
         "| comp count_distinct(xdm.source.ipv4) as distinct_ips, values(xdm.source.ipv4) as v4s, "
         "values(xdm.source.ipv6) as v6s by xdm.source.user.username\n"
         "| filter distinct_ips >= 3\n"
         "| fields xdm.source.user.username, distinct_ips, v4s, v6s\n")
    notes = _aggregates(q)
    assert len(notes) == 1 and "counts xdm.source.ipv4 (count_distinct() as distinct_ips)" in notes[0]


@pytest.mark.parametrize("comp", [
    # a count of a TEST about the address is not an address
    "count(if(xdm.source.ipv4 != null, 1, null)) as with_v4, count() as n "
    "by xdm.source.user.username",
    # grouped on the address itself: the group arm's case, satisfied here by both families
    "values(xdm.source.ipv4) as v, count() as n by xdm.source.ipv4, xdm.source.ipv6",
    # a target list where the model assigns no IPv6 target
    "values(xdm.target.ipv4) as targets, count() as n by xdm.source.user.username",
])
def test_what_is_not_a_one_family_aggregate_of_addresses_is_silent(comp):
    q = f"datamodel dataset = auth_raw\n| comp {comp}\n| fields n\n"
    assert not _aggregates(q)


def test_the_aggregate_arm_is_silent_where_the_model_only_pads_ipv6():
    q = ("datamodel dataset = auth_raw\n"
         "| comp values(xdm.source.ipv4) as ips by xdm.source.user.username\n"
         "| fields xdm.source.user.username, ips\n")
    padded = {"auth_raw": _Fields(_IP_MODEL["auth_raw"], {"xdm.source.ipv6": _PAD})}
    assert not _aggregates(q, padded)
    assert not _aggregates(q, {"auth_raw": _IP_MODEL["auth_raw"] - {"xdm.source.ipv6"}})
    assert len(_aggregates(q)) == 1


def test_the_guarded_column_carries_both_families_for_every_other_arm():
    """The guarded combination is a column built from both families, so it satisfies the key,
    the group and the null-alternative check exactly as the unguarded one does."""
    q = ("datamodel dataset = auth_raw\n"
         "| filter ((xdm.source.ipv4 != null and xdm.source.ipv4 != \"\") or "
         "xdm.source.ipv6 != null)\n"
         f"| alter source_ip = {_GUARDED}\n"
         "| comp count() as n by source_ip\n| fields source_ip, n\n")
    assert not _query_families(q, ["source_ip"])
    assert LC.column_flow(q).lineage("source_ip") == {"xdm.source.ipv4", "xdm.source.ipv6"}
    doc = _rule(q, alert_name="Seen from $source_ip")
    assert not _codes(LC.correlation_warnings(doc), "WARN-CORR-NULL-ALTERNATIVE")
    assert not LC.correlation_problems(doc)


def test_every_new_code_names_its_evidence():
    """OBSERVED or REASONED appears wherever a message states a platform or editor behaviour, so
    nobody reads an inference as a sighting."""
    doc = _rule(_ARRAY_Q, alert_name="via $tools", alert_description="from $tools")
    for text in LC.alert_text_problems(doc) + LC.alert_text_warnings(doc):
        assert "OBSERVED" in text


def test_a_model_failure_returns_a47_to_its_literal_reading(monkeypatch, fresh_flow_cache):
    """When the model abstains, USER and IP are judged as they were before it, by literal path,
    and the lineage-only notices say nothing."""
    monkeypatch.setattr(LC, "_lexical_ambiguity", lambda q: "forced for the test")
    q = ("datamodel dataset = auth_raw\n| comp values(xdm.source.user.username) as accounts "
         "by xdm.source.ipv4, xdm.source.ipv6\n"
         "| alter source_ip = coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))\n"
         "| fields xdm.source.ipv4, xdm.source.ipv6, accounts, source_ip\n")
    doc = _user(q, {"actor_effective_username": "accounts", "action_remote_ip": "source_ip",
                    "action_local_ip": "xdm.source.ipv4"})
    problems = LC.alert_mapping_problems(doc, _IP_MODEL)
    literal = "but this query emits none of them. Fix: emit one and map it"
    assert any("USER grouping artifact" in p and literal in p for p in problems)
    assert any("IP grouping artifact" in p and literal in p for p in problems)
    assert not any(p.startswith("INFO-CORR-") for p in problems)


# --- a coalesce() alias is only as unique as its weakest operand -----------------------------
#
# Every query below is invented. The narrower-key exemption is the only reader of
# `_is_unique_identifier`, and it is a notice, so the change can add a notice and never a refusal.

@pytest.mark.parametrize("rhs,unique", [
    ("coalesce(xdm.target.resource.name, xdm.target.resource.id)", False),
    ("coalesce(xdm.target.resource.id, \"UNKNOWN\")", False),
    ("coalesce(xdm.target.resource.id, xdm.event.id)", True),
    ("(coalesce(xdm.target.resource.id, xdm.target.resource.name))", False),
    ("xdm.target.resource.id", True),
    ("lowercase(xdm.target.resource.id)", True),
])
def test_a_coalesce_alias_is_only_as_unique_as_its_weakest_operand(rhs, unique):
    """coalesce() returns its first operand that is set, so the alias holds each operand's value
    on some records: a name first and an id second is a name wherever a name is present, and a
    literal default is one shared value for every record lacking the id."""
    q = (f"datamodel dataset = vault_raw\n| alter key_ref = {rhs}\n"
         "| comp count() as writes by key_ref, xdm.event.type\n")
    assert LC._is_unique_identifier("key_ref", q) is unique
    narrow = [n for n in LC.suppression_notices(_sup(["key_ref"], q), {}) if "NARROWER" in n]
    assert bool(narrow) is not unique


def test_a_coalesce_in_any_assignment_of_the_alias_counts():
    """The second assignment of a multi-assignment alter is read, and so is a reassignment."""
    q = ("datamodel dataset = vault_raw\n"
         "| alter kind = xdm.event.type, key_ref = coalesce(xdm.target.resource.name, "
         "xdm.target.resource.id)\n| comp count() as writes by key_ref, kind\n")
    assert not LC._is_unique_identifier("key_ref", q)


def test_the_coalesce_reading_survives_a_model_failure(monkeypatch, fresh_flow_cache):
    monkeypatch.setattr(LC, "_lexical_ambiguity", lambda q: "forced for the test")
    q = ("datamodel dataset = vault_raw\n| alter key_ref = coalesce(xdm.target.resource.name, "
         "xdm.target.resource.id)\n| comp count() as writes by key_ref, xdm.event.type\n")
    assert LC.column_flow(q).error
    assert not LC._is_unique_identifier("key_ref", q)
    assert LC._is_unique_identifier_v070("key_ref", q), "0.7.0 accepted it on any token"


# --- a filter literal the model cannot produce ---------------------------------------------
#
# The modelled map below is built locally in both shapes the contract allows. Every dataset,
# value and field is invented; the shapes are the ones the pack-building session's audit and
# its history produced.

def _closed(*values):
    return {"values": list(values), "open": False}


def _vmap(facts, extra=(), shape="attr", ds="ne_raw"):
    paths = set(facts) | set(extra)
    if shape == "attr":
        return {ds: _Fields(paths, facts)}
    if shape == "mapping":
        return {ds: {p: facts.get(p, {"values": [], "open": True}) for p in paths}}
    return {ds: paths}


_VQ = "datamodel dataset = ne_raw\n| filter {}\n| fields xdm.*\n"


def _vocab(filt, model):
    return LC.vocabulary_problems(_rule(_VQ.format(filt)), model)


def _vcodes(problems):
    return sorted(p.split(":")[0] for p in problems)


_OUT, _NEVER = "ERR-CORR-FILTER-OUTSIDE-MODEL", "ERR-CORR-FILTER-NEVER-MATCHES"


@pytest.mark.parametrize("shape", ["attr", "mapping"])
def test_a_value_no_branch_assigns_can_never_match(shape):
    """The inverse case: the literal is outside a closed vocabulary, so the stage is dead."""
    ps = _vocab('xdm.event.type = "network"',
                _vmap({"xdm.event.type": _closed("authentication", "system")}, shape=shape))
    assert _vcodes(ps) == [_NEVER, _OUT]
    assert "can never select a row" in ps[0] and "query line 2" in ps[0]


def test_a_positive_comparison_covering_the_whole_vocabulary_is_a_scope_and_passes():
    """`= X` where X is the only value the model assigns selects every row it writes: correct
    content, and never reported."""
    assert _vocab('xdm.target.resource.type = "webhook"',
                  _vmap({"xdm.target.resource.type": _closed("webhook")})) == []


def test_a_negation_of_a_value_never_assigned_excludes_nothing_and_is_refused():
    """The pre-fix shape the audit found: `!= "Local"` against a model that writes "Universal"
    or null. The term excludes nothing, and the stage still selects rows, so it is named alone."""
    ps = _vocab('xdm.auth.service != null and xdm.auth.service != "Local"',
                _vmap({"xdm.auth.service": _closed("Universal", None)}))
    assert _vcodes(ps) == [_OUT] and "excludes nothing the model can produce" in ps[0]


def test_the_two_terms_the_audit_found_are_both_named_and_the_stage_is_not_dead():
    filt = ('xdm.source.user.user_type = "SERVICE_ACCOUNT"\n'
            '    and (xdm.logon.type = XDM_CONST.LOGON_TYPE_NETWORK\n'
            '         or (xdm.auth.service != null and xdm.auth.service != "Local"))')
    model = _vmap({"xdm.logon.type": _closed("XDM_CONST.LOGON_TYPE_SERVICE",
                                             "XDM_CONST.LOGON_TYPE_INTERACTIVE", None),
                   "xdm.auth.service": _closed("Universal", None)},
                  ["xdm.source.user.user_type"])
    ps = _vocab(filt, model)
    assert _vcodes(ps) == [_OUT, _OUT]
    assert any("LOGON_TYPE_NETWORK" in p for p in ps) and any('"Local"' in p for p in ps)


def test_the_rewritten_guard_passes():
    model = _vmap({"xdm.logon.type": _closed("XDM_CONST.LOGON_TYPE_SERVICE")},
                  ["xdm.network.application_protocol"])
    assert _vocab("xdm.network.application_protocol != null", model) == []


@pytest.mark.parametrize("filt", [
    'xdm.auth.service != "Universal"',
    'not (xdm.auth.service = "Universal")',
    'xdm.auth.service not in ("Universal")',
])
def test_a_negation_covering_a_nullable_vocabulary_is_never_called_dead(filt):
    """XQL's semantics for `!=` on a null field are pinned nowhere this bundle can cite. Under
    one reading these select every record the model leaves null, so excluding the whole
    vocabulary is not a dead stage, and nothing is refused."""
    assert _vocab(filt, _vmap({"xdm.auth.service": _closed("Universal", None)})) == []


@pytest.mark.parametrize("filt", [
    'xdm.event.type in ("auth*", "security_*")',
    'xdm.event.type = "auth*"',
    'xdm.event.type not in ("*diag*")',
])
def test_a_literal_holding_a_wildcard_is_a_pattern_and_is_not_judged(filt):
    model = _vmap({"xdm.event.type": _closed("authentication", "security_administration")})
    assert _vocab(filt, model) == []


@pytest.mark.parametrize("filt,still", [
    ('xdm.event.type in ("authentication", "login")', "still selects by its other members"),
    ('xdm.event.type not in ("authentication", "login")', "still excludes by its other members"),
])
def test_a_dead_member_of_a_list_is_named_and_the_term_is_not_called_dead(filt, still):
    ps = _vocab(filt, _vmap({"xdm.event.type": _closed("authentication", "system")}))
    assert _vcodes(ps) == [_OUT] and still in ps[0] and '"login"' in ps[0]


def test_a_dead_disjunct_is_named_without_calling_the_stage_dead():
    model = _vmap({"xdm.logon.type": _closed("XDM_CONST.LOGON_TYPE_SERVICE", None)},
                  ["xdm.source.ipv4"])
    ps = _vocab("(xdm.logon.type = XDM_CONST.LOGON_TYPE_NETWORK or xdm.source.ipv4 != null)",
                model)
    assert _vcodes(ps) == [_OUT]


def test_an_unassigned_field_is_the_path_arm_and_runs_on_plain_sets():
    """The shape every caller passes today: plain path sets run the path arm and nothing else."""
    plain = {"ne_raw": {"xdm.event.type"}}
    assert _vocab('xdm.event.type = "zzz"', plain) == []
    assert _vcodes(_vocab('xdm.event.outcome = "FAILED"', plain)) == [_NEVER, _OUT]
    assert _vcodes(_vocab("xdm.observer.action != null", plain)) == [_NEVER, _OUT]
    assert _vocab("xdm.observer.action = null", plain) == []
    ps = _vocab('xdm.observer.action != "allow"', plain)
    assert _vcodes(ps) == [_OUT] and "tests nothing" in ps[0]


def test_the_observer_vendor_and_product_are_not_judged_unassigned():
    """A vendor dashboard filters on both on a dataset whose model sets neither; until a tenant
    reading says whether the platform fills them, an unassigned one is not called null."""
    plain = {"ne_raw": {"xdm.event.type"}}
    assert _vocab('xdm.observer.vendor = "Acme" and xdm.observer.product = "Gate"', plain) == []


def test_a_dataset_assigning_the_path_without_facts_makes_it_open():
    q = 'datamodel dataset in (a_raw, b_raw)\n| filter xdm.event.type = "b_value"\n'
    model = {"a_raw": _Fields({"xdm.event.type"}, {"xdm.event.type": _closed("a_value")}),
             "b_raw": {"xdm.event.type"}}
    assert LC.vocabulary_problems(_rule(q), model) == []


def test_two_datasets_union_their_vocabularies():
    model = {"a_raw": _Fields({"xdm.event.type"}, {"xdm.event.type": _closed("a_only")}),
             "b_raw": _Fields({"xdm.event.type"}, {"xdm.event.type": _closed("b_only")})}
    q = 'datamodel dataset in (a_raw, b_raw)\n| filter xdm.event.type = "{}"\n'
    assert LC.vocabulary_problems(_rule(q.format("b_only")), model) == []
    assert _vcodes(LC.vocabulary_problems(_rule(q.format("neither")), model)) == [_NEVER, _OUT]


@pytest.mark.parametrize("q", [
    'datamodel dataset = ne_raw\n| union (datamodel dataset = other_raw)\n'
    '| filter xdm.alert.category = "x"\n',
    'datamodel dataset = ne_raw\n| join (datamodel dataset = other_raw | fields xdm.alert.category)'
    ' as o o.xdm.alert.category = xdm.alert.category\n| filter xdm.alert.category = "x"\n',
    'datamodel dataset = ne_raw\n| comp values(xdm.source.user.username) as '
    'xdm.target.user.username by xdm.event.type\n| filter xdm.target.user.username != null\n',
    'datamodel dataset = ne_raw\n| alter xdm.event.type = "zzz"\n| filter xdm.event.type = "zzz"\n',
    'datamodel dataset = ne_raw\n| config case_sensitive = true\n| filter xdm.event.type != "A"\n',
    'dataset = ne_raw\n| filter xdm.event.type = "zzz"\n',
    'datamodel dataset = ne_raw\n// | filter xdm.event.type = "zzz"\n| fields xdm.*\n',
])
def test_what_cannot_be_judged_without_guessing_is_left_alone(q):
    """After a join or union the filter reads a merged row; a field the query wrote is not the
    model's; `config` changes matching; a raw query has no xdm facts; a comment is not a filter."""
    model = {"ne_raw": _Fields({"xdm.event.type", "xdm.source.user.username"},
                               {"xdm.event.type": _closed("a")}),
             "other_raw": {"xdm.alert.category"}}
    assert LC.vocabulary_problems(_rule(q), model) == []


@pytest.mark.parametrize("facts,filt", [
    ({"xdm.event.type": {"values": ["a"], "open": True}}, 'xdm.event.type = "zzz"'),
    ({"xdm.source.user.user_type": _closed("XDM_CONST.USER_TYPE_REGULAR")},
     'xdm.source.user.user_type = "SERVICE_ACCOUNT"'),
    ({"xdm.event.type": _closed("authentication")}, 'xdm.event.type = "Authentication"'),
    ({"xdm.event.operation": _closed("XDM_CONST.OPERATION_TYPE_DELETE")},
     "xdm.event.operation = ENUM.OPERATION_TYPE_DELETE"),
    ({"xdm.event.type": _closed("a")}, 'lowercase(xdm.event.type) = "zzz"'),
    ({"xdm.event.type": _closed("a")}, 'xdm.event.type contains "zzz"'),
    ({"xdm.event.tags": _closed("a")}, 'xdm.event.tags = "zzz"'),
])
def test_an_open_vocabulary_a_symbol_against_text_or_an_opaque_term_is_not_judged(facts, filt):
    """A string against a symbol is unjudged: how a symbol renders as text is pinned only for
    the outcome family. Case is folded. An array-typed path is not a scalar vocabulary."""
    assert _vocab(filt, _vmap(facts)) == []


def test_an_empty_assigned_set_or_no_map_is_unknown():
    assert _vocab('xdm.event.type = "zzz"', {"ne_raw": set()}) == []
    assert _vocab('xdm.event.type = "zzz"', None) == []
    assert _vocab('xdm.event.type = "zzz"', {"elsewhere_raw": {"xdm.event.type"}}) == []


def test_the_vocabulary_check_refuses_through_correlation_problems():
    doc = _rule(_VQ.format('xdm.event.type = "network"'))
    model = _vmap({"xdm.event.type": _closed("authentication")})
    assert _codes(LC.correlation_problems(doc, model), _NEVER)
    assert not _codes(LC.correlation_problems(doc), _NEVER), "no map: nothing to judge against"


def test_the_vocabulary_check_abstains_when_the_model_does(monkeypatch, fresh_flow_cache):
    monkeypatch.setattr(LC, "_lexical_ambiguity", lambda q: "forced for the test")
    assert _vocab('xdm.event.outcome = "FAILED"', {"ne_raw": {"xdm.event.type"}}) == []


# --- the shape notices: realert, volatile key, class only, standing condition ------------------
#
# Notices only. They reach a caller through `shape_notices`, never through `correlation_problems`
# and never through `suppression_notices`, whose notices a caller with no notice list refuses.

def _sched(q, window="2 hours", cron="*/10 * * * *", mute="1 hours", key=None, **extra):
    doc = {"name": "r", "xql_query": q, "execution_mode": "SCHEDULED", "search_window": window,
           "crontab": cron, "suppression_enabled": True, "suppression_duration": mute,
           "suppression_fields": key or ["xdm.source.user.username"]}
    doc.update(extra)
    return doc


_SQ = ('datamodel dataset = gw_raw\n| filter xdm.event.type = "prompt" and '
       'xdm.alert.name = "injection"\n| fields xdm.source.user.username, xdm.event.type\n')


def test_cron_firings_are_exact():
    assert LC.cron_firings("*/10 * * * *", days=1)[:3] == [0, 600, 1200]
    weekly = LC.cron_firings("31 7 * * 1", days=15)
    assert len(weekly) == 3 and weekly[1] - weekly[0] == 7 * 86400
    assert LC.cron_firings("0 6 1 * *") is None and LC.cron_firings("bogus") is None


def test_a_mute_shorter_than_the_window_is_a_realert():
    notes = LC.realert_notices(_sched(_SQ))
    assert len(notes) == 1 and notes[0].startswith("INFO-CORR-REALERT")
    assert "up to 1 extra alert" in notes[0] and "at least '2 hours'" in notes[0]


def test_overlap_alone_with_a_mute_as_long_as_the_window_is_not_a_realert():
    """The CORRECTED premise: a window longer than the schedule slides the threshold, it does
    not inflate one run's count, and a mute that outlasts the window leaves nothing to report."""
    assert LC.realert_notices(_sched(_SQ, mute="2 hours")) == []
    assert LC.realert_notices(_sched(_SQ, mute="4 hours")) == []


def test_a_counting_rollup_muted_for_exactly_its_window_is_not_a_realert():
    """references/suppression.md reads a duration EQUAL to search_window on a rollup that counts
    what it folds, with the cron dividing the window, as compliant: the run on the mute's edge
    reads a window past every record the muted alert reported. The page says the linter agrees,
    so this pins it: a per-actor rollup, key equal to its by list, 1h window, */15, 1h mute."""
    q = ("datamodel dataset = cf_raw\n| filter xdm.event.type = \"change\"\n"
         "| comp count() as changes, count_distinct(xdm.target.resource.name) as objects "
         "by xdm.source.user.username, xdm.source.cloud.project\n"
         "| fields xdm.source.user.username, xdm.source.cloud.project, changes, objects\n")
    doc = _sched(q, window="1 hours", cron="*/15 * * * *", mute="1 hours",
                 key="xdm.source.user.username|xdm.source.cloud.project")
    assert not LC._a41_rollup_is_inert(doc), "an entity rollup, not the inert shape"
    assert LC.realert_notices(doc) == []
    assert LC.realert_notices(_sched(q, window="1 hours", cron="*/15 * * * *", mute="45 minutes",
                                     key="xdm.source.user.username|xdm.source.cloud.project"))


def test_a_weekly_schedule_with_a_week_window_is_not_a_realert():
    """Exact firings, not the lower bound: a weekly cron read as daily would invent re-alerts."""
    assert LC.realert_notices(_sched(_SQ, window="168 hours", cron="31 7 * * 1",
                                     mute="24 hours")) == []


def test_a_daily_mute_on_a_daily_schedule_is_the_edge_and_names_the_ceiling():
    notes = LC.realert_notices(_sched(_SQ, window="26 hours", cron="17 6 * * *",
                                      mute="24 hours"))
    assert len(notes) == 1 and "very instant the mute lapses" in notes[0]
    assert "not established to install" in notes[0] and "OBSERVED" in notes[0]


def test_a_window_above_a_day_names_the_window_and_schedule_lever():
    notes = LC.realert_notices(_sched(_SQ, window="26 hours", cron="37 * * * *",
                                      mute="24 hours"))
    assert "up to 1 extra" in notes[0]
    assert "bring the window to a day or less on a schedule shorter than a day" in notes[0]


def test_suppression_off_with_a_matched_window_is_not_a_realert():
    doc = _sched(_SQ, window="10 minutes", suppression_enabled=False)
    assert LC.realert_notices(doc) == []
    assert LC.realert_notices(_sched(_SQ, suppression_enabled=False))[0].count("suppression is off")


@pytest.mark.parametrize("age", [
    '| alter first_seen_age_ms = subtract(to_epoch(current_time(), "MILLIS"), '
    'to_epoch(first_seen, "MILLIS"))\n| filter first_seen_age_ms < 3600000\n',
    '| filter timestamp_diff(current_time(), first_seen, "MINUTE") < 60\n',
    '| filter timestamp_diff(current_time(), first_seen, "MINUTE") <= 59\n',
])
def test_an_age_filter_that_retires_the_subject_before_the_mute_lapses_is_silent(age):
    """Re-pinned at 0.11.0. This case was `"MINUTE") <= 60` against a 1 hour mute, read as a
    60 minute life; `timestamp_diff` truncates, so `<= 60` keeps the subject until just under 61
    minutes, and that rule CAN re-raise (the pair below). `< 60` and `<= 59` are the 60 minute
    life it meant."""
    q = ("datamodel dataset = gw_raw\n| comp min(_time) as first_seen by "
         "xdm.source.user.username\n" + age + "| fields xdm.source.user.username, first_seen\n")
    assert LC.realert_notices(_sched(q)) == []
    assert LC.realert_notices(_sched(q.replace("3600000", "7200000").replace("< 60", "< 90")
                                     .replace("<= 59", "<= 90")))


def _aged(age):
    return ("datamodel dataset = gw_raw\n| comp min(_time) as first_seen by "
            "xdm.source.user.username\n" + age + "| fields xdm.source.user.username, first_seen\n")


@pytest.mark.parametrize("unit, n, window, mute", [
    ("MINUTE", 60, "2 hours", "1 hours"),
    ("HOUR", 6, "12 hours", "6 hours"),
])
def test_a_truncating_age_written_le_lives_one_unit_longer_than_it_reads(unit, n, window, mute):
    """K58 (2026-11-08 note): `timestamp_diff(a, b, "HOUR")` truncates -- 2 hours 28 minutes is 2
    (OBSERVED by the pack-building session) -- so `<= N` holds every age from N up to just under
    N + 1 units. Read as N, it silenced INFO-CORR-REALERT on a mute of exactly N units that the
    subject outlives. Each pair: `<= N` notices, as the equivalent `< N + 1` always did; `< N`
    and `<= N - 1` stay silent."""
    le = f'| filter timestamp_diff(current_time(), first_seen, "{unit}") <= {n}\n'
    lt_next = f'| filter timestamp_diff(current_time(), first_seen, "{unit}") < {n + 1}\n'
    lt = f'| filter timestamp_diff(current_time(), first_seen, "{unit}") < {n}\n'
    le_prev = f'| filter timestamp_diff(current_time(), first_seen, "{unit}") <= {n - 1}\n'
    assert len(LC.realert_notices(_sched(_aged(le), window=window, mute=mute))) == 1
    assert len(LC.realert_notices(_sched(_aged(lt_next), window=window, mute=mute))) == 1
    assert LC.realert_notices(_sched(_aged(lt), window=window, mute=mute)) == []
    assert LC.realert_notices(_sched(_aged(le_prev), window=window, mute=mute)) == []


def test_an_alias_built_from_a_truncating_age_is_read_the_same_way():
    alias = ('| alter age_h = timestamp_diff(current_time(), first_seen, "HOUR")\n'
             '| filter age_h <= 6\n')
    assert len(LC.realert_notices(_sched(_aged(alias), window="12 hours", mute="6 hours"))) == 1
    assert LC.realert_notices(_sched(_aged(alias.replace("<= 6", "< 6")), window="12 hours",
                                     mute="6 hours")) == []


def test_the_exact_subtraction_form_is_not_widened():
    """`subtract(to_epoch(...), to_epoch(...))` is exact to its own unit, so `<=` there is read
    as written."""
    exact = ('| alter age_ms = subtract(to_epoch(current_time(), "MILLIS"), '
             'to_epoch(first_seen, "MILLIS"))\n| filter age_ms <= 3600000\n')
    assert LC.realert_notices(_sched(_aged(exact))) == []


# --- 0.11.0: INFO-CORR-MUTE-OVER-WINDOW, the counting ceiling nothing read ----------------------
#
# The pack-building session reported on 2026-11-06 that `realert_notices` returns before reading
# anything when the mute is at least the window, so a counting rule's mute LONGER than its window
# linted clean, on most rules of one shipped pack. The ceiling is suppression.md's counting row.
# The owner ruled the same day that a counting rule's mute EQUALS its window: silent at equal.

_COUNTING_Q = ("datamodel dataset = fw_raw\n"
               "| comp count_distinct(xdm.target.ipv4) as targets by xdm.source.ipv4, "
               "xdm.source.ipv6\n| filter targets >= 5\n"
               "| fields xdm.source.ipv4, xdm.source.ipv6, targets\n")
_COUNTING_KEY = ["xdm.source.ipv4", "xdm.source.ipv6"]


def test_a_counting_rollup_muted_longer_than_its_window_is_noted():
    notes = LC.mute_over_window_notices(
        _sched(_COUNTING_Q, window="2 hours", mute="24 hours", key=_COUNTING_KEY))
    assert len(notes) == 1 and notes[0].startswith("INFO-CORR-MUTE-OVER-WINDOW")
    assert "'24 hours' is longer than search_window '2 hours'" in notes[0]
    assert "Duration follows the key's specificity" in notes[0]
    assert "suppression_duration '2 hours'" in notes[0]
    # realert_notices returns before reading anything here: this is the only finding.
    assert LC.realert_notices(
        _sched(_COUNTING_Q, window="2 hours", mute="24 hours", key=_COUNTING_KEY)) == []
    shape = LC.shape_notices(
        _sched(_COUNTING_Q, window="2 hours", mute="24 hours", key=_COUNTING_KEY))
    assert [n for n in shape if n.startswith("INFO-CORR-MUTE-OVER-WINDOW")] == notes


@pytest.mark.parametrize("mute", ["2 hours", "1 hours"])
def test_a_counting_rollup_muted_for_its_window_or_less_is_not_noted(mute):
    """Equal is the owner's ruling (2026-11-06); shorter is INFO-CORR-REALERT's to judge."""
    assert LC.mute_over_window_notices(
        _sched(_COUNTING_Q, window="2 hours", mute=mute, key=_COUNTING_KEY)) == []


def test_an_age_gate_does_not_silence_a_mute_over_the_window():
    """Re-pinned by the 0.11.0 review (F14). This test first pinned SILENCE under a `< 6` hour gate
    on `first_seen` against a 24 hour mute and a 2 hour window, as the reply to L3 promised. But
    `first_seen` is `min(_time)` over the rows the run reads, which the 2 hour window bounds, so
    the gate never drops a row: once the subject's rows leave the window it is new again, and
    the mute that outlasts the window hides that separate finding, which is the L3 defect
    itself. In this notice's range no window-bounded gate makes a subject one finding."""
    aged = ("datamodel dataset = fw_raw\n"
            "| comp min(_time) as first_seen, count_distinct(xdm.target.ipv4) as targets "
            "by xdm.source.ipv4, xdm.source.ipv6\n"
            '| filter timestamp_diff(current_time(), first_seen, "HOUR") < 6\n'
            "| fields xdm.source.ipv4, xdm.source.ipv6, targets, first_seen\n")
    for gate in ("< 6", "< 30"):
        doc = _sched(aged.replace("< 6", gate), window="2 hours", mute="24 hours",
                     key=_COUNTING_KEY)
        notes = LC.mute_over_window_notices(doc)
        assert len(notes) == 1, gate
        assert "age filter" not in notes[0] and "silences this" not in notes[0]


def test_a_mute_over_a_window_above_a_day_names_the_window_as_the_lever():
    """F18: for a window above a day the notice's own fix would be a mute above 24 hours, which
    is not established to install, so it points at the window and the schedule instead, as
    INFO-CORR-REALERT does."""
    notes = LC.mute_over_window_notices(
        _sched(_COUNTING_Q, window="48 hours", mute="72 hours", key=_COUNTING_KEY))
    assert len(notes) == 1 and "not established to install" in notes[0]
    assert "Above a day, the mute is not the lever" in notes[0]
    short = LC.mute_over_window_notices(
        _sched(_COUNTING_Q, window="2 hours", mute="24 hours", key=_COUNTING_KEY))
    assert "not established to install" not in short[0]


@pytest.mark.parametrize("change", [
    {"execution_mode": "REAL_TIME"}, {"suppression_enabled": False},
    {"suppression_duration": "a day"}, {"crontab": "0 6 1 * *"},
    {"suppression_fields": ["xdm.event.id"]},
])
def test_what_is_not_a_scheduled_counting_mute_is_not_noted(change):
    doc = _sched(_COUNTING_Q, window="2 hours", mute="24 hours", key=_COUNTING_KEY)
    doc.update(change)
    if "suppression_fields" in change:
        doc["xql_query"] = _COUNTING_Q.replace("by xdm.source.ipv4,", "by xdm.event.id,")
    assert LC.mute_over_window_notices(doc) == []


def test_a_rule_that_counts_nothing_is_not_noted():
    """A per-record rule, and a comp that lists without counting, are not the counting row."""
    assert LC.mute_over_window_notices(_sched(_SQ, window="2 hours", mute="24 hours")) == []
    listing = _COUNTING_Q.replace("count_distinct(xdm.target.ipv4) as targets",
                                  "values(xdm.target.ipv4) as targets").replace(
        "| filter targets >= 5\n", "")
    assert LC.mute_over_window_notices(
        _sched(listing, window="2 hours", mute="24 hours", key=_COUNTING_KEY)) == []


def test_an_inert_rollup_is_not_a_realert():
    doc = {"name": "r", "xql_query": ROLLUP_Q, "execution_mode": "SCHEDULED",
           "search_window": "12 hours", "crontab": "0 */6 * * *", "suppression_enabled": True,
           "suppression_duration": "1 hours",
           "suppression_fields": ["xdm.target.application.name", "xdm.source.host.os_family",
                                  "xdm.event.type"]}
    assert LC._a41_rollup_is_inert(doc)
    assert LC.realert_notices(doc) == []


@pytest.mark.parametrize("change", [
    {"execution_mode": "REAL_TIME"}, {"crontab": "0 6 1 * *"}, {"search_window": "2 hour"},
    {"suppression_duration": "an hour"},
])
def test_what_the_schedule_check_cannot_read_it_does_not_report(change):
    doc = _sched(_SQ)
    doc.update(change)
    assert LC.realert_notices(doc) == []


_VK = ("datamodel dataset = keys_raw\n"
       "| comp count_distinct(xdm.event.outcome_reason) as distinct_states,\n"
       "       values(xdm.event.outcome_reason) as states_seen,\n"
       "       max(xdm.target.resource.size) as biggest, max(_time) as last_seen,\n"
       "       latest(xdm.event.outcome_reason) as latest_state, count() as writes\n"
       "    by xdm.target.resource.id\n"
       "| filter distinct_states > 1\n"
       "| alter state_band = if(writes > 10, \"many\", \"few\"), seen_now = current_time(),\n"
       "        id_text = to_string(xdm.target.resource.id)\n"
       "| fields xdm.target.resource.id, states_seen, biggest, last_seen, latest_state,\n"
       "         state_band, seen_now, id_text, writes\n")


@pytest.mark.parametrize("field,volatile", [
    ("states_seen", True), ("biggest", True), ("state_band", True), ("seen_now", True),
    ("writes", True), ("last_seen", False), ("latest_state", False), ("id_text", False),
    ("xdm.target.resource.id", False),
])
def test_a_key_field_that_moves_with_no_new_evidence_is_noted(field, volatile):
    """A window aggregate moves when a record leaves the window; `max` over time, `latest` and
    `last` move only on a new record; a column built from either inherits it."""
    doc = _sched(_VK, window="26 hours", cron="37 * * * *", mute="24 hours",
                 key=["xdm.target.resource.id", field])
    notes = LC.volatile_key_notices(doc)
    assert bool(notes) is volatile
    assert all(n.startswith("INFO-CORR-VOLATILE-KEY") and repr(field) in n for n in notes)


def test_a_statement_about_suppression_naming_the_field_clears_it():
    stated = ("// Suppression: keyed on the object and states_seen, so a new state raises again;\n"
              "//   a state leaving the window moves the key too, and that repeat is accepted.\n")
    doc = _sched(stated + _VK, window="26 hours", cron="37 * * * *", mute="24 hours",
                 key=["xdm.target.resource.id", "states_seen"])
    assert LC.volatile_key_notices(doc) == []


def test_a_sentence_about_a_new_api_key_does_not_clear_it():
    """In an API-key pack "key" names the credential. A sentence that is not about suppression
    clears nothing, however many of the right words it carries."""
    loose = "// Threshold: CHOSEN. states_seen > 1 is structural; a new API key alerts again.\n"
    doc = _sched(loose + _VK, window="26 hours", cron="37 * * * *", mute="24 hours",
                 key=["xdm.target.resource.id", "states_seen"])
    assert len(LC.volatile_key_notices(doc)) == 1


def test_a_member_of_an_expanded_set_is_not_volatile():
    """After arrayexpand each row holds one member: a record leaving the window removes the row,
    it does not change a key."""
    q = ("datamodel dataset = keys_raw\n| comp values(xdm.source.user.username) as accounts "
         "by xdm.source.ipv4\n| alter account = accounts\n| arrayexpand account\n"
         "| fields xdm.source.ipv4, account\n")
    doc = _sched(q, window="26 hours", cron="37 * * * *", mute="24 hours",
                 key=["xdm.source.ipv4", "account"])
    assert LC.volatile_key_notices(doc) == []


def test_a_mute_that_cannot_span_two_runs_makes_the_key_irrelevant():
    doc = _sched(_VK, window="12 hours", cron="0 */6 * * *", mute="1 hours",
                 key=["xdm.target.resource.id", "states_seen"])
    assert LC.volatile_key_notices(doc) == []


def test_free_text_in_the_key_is_noted_unless_the_model_closes_it():
    q = ("datamodel dataset = waf_raw\n| filter xdm.event.type = \"block\"\n"
         "| fields xdm.event.id, xdm.alert.description, xdm.source.ipv4\n")
    doc = _sched(q, window="2 hours", cron="*/30 * * * *", mute="2 hours",
                 key=["xdm.source.ipv4", "xdm.alert.description"])
    notes = LC.volatile_key_notices(doc)
    assert len(notes) == 1 and "free text" in notes[0]
    closed = {"waf_raw": _Fields({"xdm.alert.description", "xdm.source.ipv4", "xdm.event.type"},
                                 {"xdm.alert.description": _closed("Blocked by rule set A")})}
    assert LC.volatile_key_notices(doc, closed) == []
    named = "// Suppression: xdm.alert.description is the rule signature, fixed per class.\n"
    assert LC.volatile_key_notices(dict(doc, xql_query=named + q)) == []


def test_the_volatile_key_notice_never_rides_the_suppression_channels():
    doc = _sched(_VK, window="26 hours", cron="37 * * * *", mute="24 hours",
                 key=["xdm.target.resource.id", "states_seen"])
    assert _codes(LC.shape_notices(doc), "INFO-CORR-VOLATILE-KEY")
    warnings = []
    assert not any("VOLATILE" in n for n in LC.suppression_notices(doc, None, warnings) + warnings)
    assert not any("VOLATILE" in p for p in LC.correlation_problems(doc))


@pytest.mark.parametrize("column", sorted(LC.CLASS_COLUMNS))
def test_a_single_class_column_as_the_whole_selection_is_noted(column):
    q = f'datamodel dataset = cf_raw\n| filter {column} = "kind_a"\n| fields {column}\n'
    notes = LC.class_only_notices(_rule(q))
    assert len(notes) == 1 and notes[0].startswith("INFO-CORR-CLASS-ONLY") and column in notes[0]


@pytest.mark.parametrize("filt", [
    'xdm.event.type = "authentication" and xdm.source.user.username != null',
    'xdm.event.type = "authentication" and xdm.source.user.username != ""',
    'arrayindex(xdm.event.tags, 0) = "AUTHENTICATION"',
    'xdm.event.tags contains "AUTHENTICATION"',
    'xdm.event.type in ("authentication", "logon")',
])
def test_an_existence_guard_or_a_function_name_does_not_count_as_a_selection(filt):
    q = f"datamodel dataset = cf_raw\n| filter {filt}\n| fields xdm.event.type\n"
    assert len(LC.class_only_notices(_rule(q))) == 1


@pytest.mark.parametrize("q,noted", [
    ("datamodel dataset = cf_raw\n| fields xdm.event.type\n", True),
    ('datamodel dataset = cf_raw\n| filter xdm.event.operation = "CREATE" and '
     'xdm.target.resource.type = "api-keys"\n', False),
    ('datamodel dataset = cf_raw\n| filter xdm.alert.category = "Malware"\n', False),
    ('datamodel dataset = cf_raw\n| filter xdm.event.original_event_type = "token_create"\n',
     False),
    ('datamodel dataset = cf_raw\n| alter kind = lowercase(xdm.event.type)\n'
     '| filter kind = "authentication"\n', True),
    ('datamodel dataset = cf_raw\n| filter xdm.event.type = "authentication"\n'
     '| comp count() as n by xdm.source.user.username\n', False),
    ('datamodel dataset = cf_raw\n| filter xdm.event.type ~= "a|b"\n', True),
])
def test_what_is_and_is_not_a_class_only_selection(q, noted):
    """No filter at all is the same shape. A verb and an object type together are an event. A
    vendor alert category and the vendor's own event name are not kinds. An alias resolves to
    what it is built from; a comp aggregates; a pipe inside a literal does not end a stage."""
    assert bool(LC.class_only_notices(_rule(q))) is noted


_SNAP = {"keys_raw": {("xdm.event.original_event_type", "key_created")}, "wsp_raw": set()}


def _snap_doc(filt, ds="keys_raw", **extra):
    q = (f"datamodel dataset = {ds}\n| filter {filt}\n"
         "| fields xdm.target.resource.id, xdm.target.resource.name\n")
    return _sched(q, window="2 hours", cron="0 * * * *", mute="24 hours",
                  key=["xdm.target.resource.id"], **extra)


def test_a_standing_condition_is_silent_without_the_callers_facts():
    doc = _snap_doc('xdm.target.resource.sub_type = "no_expiry"')
    assert LC.standing_condition_notices(doc) == []
    notes = LC.standing_condition_notices(doc, _SNAP)
    assert len(notes) == 1 and notes[0].startswith("INFO-CORR-STANDING-CONDITION")
    assert "first run after each suppression lapse" in notes[0]


@pytest.mark.parametrize("doc", [
    _snap_doc('xdm.event.original_event_type = "key_created"'),
    _snap_doc('xdm.event.original_event_type in ("key_created", "key_rotated")'),
    _snap_doc('timestamp_diff(current_time(), xdm.target.resource.create_time, "HOUR") < 24'),
    _sched("datamodel dataset = keys_raw\n| alter age = timestamp_diff(current_time(), "
           "xdm.target.resource.create_time, \"HOUR\")\n| filter age < 24\n"),
    _sched("datamodel dataset = keys_raw\n| comp count_distinct(xdm.event.outcome) as states "
           "by xdm.target.resource.id\n| filter states > 1\n"),
    _sched("// Shape: POSTURE. A daily reminder per unfixed key is the intent.\n"
           "datamodel dataset = keys_raw\n| filter xdm.target.resource.sub_type = \"no_expiry\"\n"),
    _snap_doc('xdm.target.resource.sub_type = "no_expiry"', ds="audit_raw"),
    _sched("datamodel dataset in (keys_raw, audit_raw)\n| filter xdm.event.type = \"x\"\n"),
])
def test_what_turns_state_into_an_event_or_declares_a_posture_clears_it(doc):
    """A freshness gate in the model or in the correlation, a transition, a declared posture,
    and a dataset that is not a snapshot all clear it."""
    assert LC.standing_condition_notices(doc, _SNAP) == []


def test_with_suppression_off_a_standing_condition_raises_on_every_run():
    doc = _snap_doc('xdm.target.resource.sub_type = "no_expiry"', suppression_enabled=False)
    assert "on every run" in LC.standing_condition_notices(doc, _SNAP)[0]


def test_the_shape_notices_never_refuse_and_reach_the_cli_as_notices(tmp_path, monkeypatch,
                                                                      capsys):
    doc = _sched(_SQ, key=["xdm.source.user.username", "xdm.event.type"],
                 mapping_strategy="CUSTOM",
                 alert_fields={"actor_effective_username": "xdm.source.user.username"})
    assert _codes(LC.shape_notices(doc), "INFO-CORR-REALERT")
    assert not any(p.startswith("INFO-") for p in LC.correlation_problems(doc))
    code, out = _run_cli(tmp_path, monkeypatch, capsys, doc, "--format", "json")
    import json as _json
    sev = {f["text"].split(":")[0]: f["severity"] for f in _json.loads(out)["findings"]}
    assert sev.get("INFO-CORR-REALERT") == "notice" and code == 0


def test_the_shape_notices_abstain_when_the_model_does(monkeypatch, fresh_flow_cache):
    monkeypatch.setattr(LC, "_lexical_ambiguity", lambda q: "forced for the test")
    doc = _sched(_VK, window="26 hours", cron="37 * * * *", mute="24 hours",
                 key=["xdm.target.resource.id", "states_seen"])
    assert LC.shape_notices(doc, None, _SNAP) == []
    assert LC.shape_notices(_snap_doc('xdm.target.resource.sub_type = "no_expiry"'),
                            None, _SNAP) == []


# --- 0.10.0: real time, A22 on the severity, the category enum, one address per side --------
#
# Every query below is invented, shaped on the pack-building session's mirror rules. A mirror runs
# REAL_TIME with crontab and search_window null, so every shape notice that reads the schedule
# must stay silent and unharmed on one.

_MIRROR_Q = ("// Suppression: xdm.event.id is the vendor's alert id, unique per alert.\n"
             "datamodel dataset = vend_raw\n"
             '| filter xdm.observer.type in ("productA", "productB")\n'
             "| alter remote_ip = coalesce(xdm.target.ipv4, xdm.source.ipv4),\n"
             "        local_ip = if(xdm.target.ipv4 != null, xdm.source.ipv4, null),\n"
             '        mirror_severity = if(xdm.alert.severity = "High", "High", "Low"),\n'
             '        mirror_category = if(xdm.alert.subcategory = "InitialAccess",\n'
             '          "Infiltration",\n'
             '          xdm.alert.subcategory = "DefenseEvasion", "Evasion",\n'
             '          xdm.alert.subcategory = "CredentialAccess", "Credential Access",\n'
             "          xdm.alert.subcategory)\n"
             "| fields _time, xdm.event.id, xdm.alert.name, xdm.alert.severity, xdm.source.ipv4,\n"
             "         xdm.target.ipv4, remote_ip, local_ip, mirror_severity, mirror_category,\n"
             "         xdm.*\n")


def _mirror(q=_MIRROR_Q, **extra):
    doc = {"name": "r", "xql_query": q, "execution_mode": "REAL_TIME", "crontab": None,
           "search_window": None, "suppression_enabled": True, "suppression_duration": "24 hours",
           "suppression_fields": ["xdm.event.id"], "severity": "User Defined",
           "user_defined_severity": "mirror_severity", "alert_category": "User Defined",
           "user_defined_category": "mirror_category", "mapping_strategy": "CUSTOM",
           "alert_fields": {"action_remote_ip": "remote_ip", "action_local_ip": "local_ip"}}
    doc.update(extra)
    return doc


def test_a_real_time_mirror_with_null_schedule_keys_is_silent_in_every_shape_notice():
    """The pin the real-time archetype needs: crontab None and search_window None read as no
    schedule, never as a crash or a re-alert, and the per-event key is not volatile."""
    doc = _mirror()
    assert LC.realert_notices(doc) == []
    assert LC.volatile_key_notices(doc) == []
    assert LC.volatile_key_notices(doc, {"vend_raw": {"xdm.event.id"}}) == []
    assert LC.shape_notices(doc) == []


def test_the_well_formed_mirror_lints_with_no_new_finding():
    doc = _mirror()
    assert LC.realtime_shape_warnings(doc) == []
    assert LC.category_enum_warnings(doc) == []
    assert LC.address_both_sides_warnings(doc) == []
    assert LC.severity_problems(doc) == []


# A22's third field: user_defined_severity

def _sev(query, field="xdm.alert.severity", severity="User Defined"):
    return {"name": "r", "severity": severity, "user_defined_severity": field,
            "xql_query": query}


def test_a_severity_field_the_projection_omits_is_refused():
    doc = _sev("datamodel dataset = testpack_raw\n| fields xdm.event.id, xdm.event.type\n")
    problems = LC.severity_problems(doc, MODELLED)
    assert len(problems) == 1 and "user_defined_severity names 'xdm.alert.severity'" in problems[0]
    assert "does not emit" in problems[0] and "suppression field. Emitted:" in problems[0]
    assert any("user_defined_severity" in p for p in LC.correlation_problems(doc, MODELLED)), (
        "it refuses: it travels through correlation_problems, as the category check does")


def test_a_severity_field_a_comp_drops_is_refused_and_one_it_emits_passes():
    q = ("datamodel dataset = testpack_raw\n| alter sev = \"High\"\n"
         "| comp count() as n by xdm.source.user.username\n")
    assert any("does not emit" in p for p in LC.severity_problems(_sev(q, "sev")))
    assert LC.severity_problems(_sev(q.replace("username\n", "username, sev\n"), "sev")) == []
    assert LC.severity_problems(_sev(
        "datamodel dataset = testpack_raw\n| fields xdm.event.id, xdm.alert.severity\n")) == []


def test_a_severity_wildcard_is_judged_against_the_model_only_with_a_map():
    q = "datamodel dataset = testpack_raw\n| fields xdm.*\n"
    assert any("no modelling rule assigns" in p for p in LC.severity_problems(_sev(q), MODELLED))
    assert LC.severity_problems(_sev(q, "xdm.event.type"), MODELLED) == []
    assert LC.severity_problems(_sev(q), None) == []
    assert LC.severity_problems(_sev("datamodel dataset = testpack_none\n| fields xdm.*\n"),
                                MODELLED) == [], "an unmodelled dataset is unknown, not broken"


@pytest.mark.parametrize("fn,key,base", [
    ("severity_problems", "user_defined_severity", {"severity": "User Defined"}),
    ("category_problems", "user_defined_category", {"alert_category": "User Defined"}),
])
def test_an_xdm_wildcard_does_not_emit_a_computed_column(fn, key, base):
    """`xdm.*` returns `xdm.` paths only, so a misspelt computed column behind it is refused,
    exactly as with no wildcard; `*` returns anything and stays a question for the model."""
    q = ("datamodel dataset = testpack_raw\n| alter mirror_severity = \"High\"\n"
         "| fields xdm.event.id, mirror_severity, xdm.*\n")
    check = getattr(LC, fn)
    assert check(dict(base, name="r", xql_query=q, **{key: "mirror_severity"})) == []
    problems = check(dict(base, name="r", xql_query=q, **{key: "mirror_severty"}))
    assert len(problems) == 1 and "does not emit" in problems[0], problems
    assert "returns only names under its own prefix" in problems[0]
    assert check(dict(base, name="r", xql_query=q.replace(", mirror_severity, xdm.*", ", xdm.*"),
                      **{key: "mirror_severity"})), "a projection that drops it is refused"
    assert check(dict(base, name="r", xql_query=q.replace("xdm.*", "*"),
                      **{key: "mirror_severty"})) == [], "`*` is unbounded"


def test_a_fixed_severity_is_not_checked_and_an_empty_field_is_refused():
    q = "datamodel dataset = testpack_raw\n| fields xdm.event.id\n"
    assert LC.severity_problems(_sev(q, severity="SEV_030_MEDIUM")) == []
    assert LC.severity_problems({"name": "r", "xql_query": q}) == []
    assert any("no field to take the severity from" in p
               for p in LC.severity_problems(_sev(q, field="")))
    assert any("no field to take the severity from" in p
               for p in LC.severity_problems(_sev(q, field=None)))


# WARN-CORR-CATEGORY-OUTSIDE-ENUM

def test_the_category_enum_is_the_sixteen_values_relayed():
    assert len(LC.CATEGORY_ENUM) == 16
    for gone in ("INITIAL_ACCESS", "COMMAND_AND_CONTROL", "DEFENSE_EVASION", "MALWARE", "IMPACT"):
        assert gone not in LC.CATEGORY_ENUM


@pytest.mark.parametrize("literal,warned", [
    ("Initial Access", True), ("Command and Control", True), ("Defense Evasion", True),
    ("Malware", True), ("CommandAndControl", True), ("CredentialAccess", True),
    ("Credential Access", False), ("Evasion", False), ("Infiltration", False),
    ("Lateral Movement", False), ("Other", False), ("PRIVILEGE_ESCALATION", False),
])
def test_a_category_literal_outside_the_closed_enum_is_warned(literal, warned):
    q = ("datamodel dataset = vend_raw\n"
         f'| alter cat = if(xdm.alert.subcategory = "X", "{literal}", xdm.alert.subcategory)\n'
         "| fields xdm.event.id, cat\n")
    doc = {"name": "r", "xql_query": q, "alert_category": "User Defined",
           "user_defined_category": "cat"}
    hits = _codes(LC.correlation_warnings(doc), "WARN-CORR-CATEGORY-OUTSIDE-ENUM")
    assert bool(hits) is warned
    if warned:
        assert literal in hits[0] and "only the spaced Title" in hits[0]
        assert "renders as category \"Other\"" in hits[0]
    assert not _codes(LC.correlation_problems(doc), "WARN-CORR-CATEGORY-OUTSIDE-ENUM")


def test_a_category_literal_is_read_where_it_is_returned_and_nowhere_else():
    """A literal the category is COMPARED with is not a value it takes; a pass-through cannot be
    judged from the file; a bare literal and a coalesce default are values it takes."""
    base = {"name": "r", "alert_category": "User Defined", "user_defined_category": "cat"}

    def warned(alter):
        q = f"datamodel dataset = vend_raw\n| alter {alter}\n| fields xdm.event.id, cat\n"
        return bool(LC.category_enum_warnings(dict(base, xql_query=q)))

    assert not warned('cat = if(xdm.alert.subcategory = "Malware", "Other", "Execution")')
    assert not warned("cat = xdm.alert.subcategory")
    assert warned('cat = "Impact"')
    assert warned('cat = coalesce(xdm.alert.subcategory, "Unknown")')
    assert not warned('cat = coalesce(xdm.alert.subcategory, "Other")')
    q = 'datamodel dataset = vend_raw\n| alter cat = "Impact"\n| fields xdm.event.id, cat\n'
    assert LC.category_enum_warnings(dict(base, xql_query=q, alert_category="EXECUTION")) == []
    assert LC.category_enum_warnings(dict(base, xql_query=q, user_defined_category="other")) == []


# WARN-CORR-ADDRESS-BOTH-SIDES
#
# Narrowed in 0.10.3, by the owner's decision of 2026-10-27, to the shape OBSERVED: Local IP an
# address it always carries, and Remote IP a `coalesce()` falling back to that same address. The
# same column under both keys, and a Remote IP reaching the address any other way, carry it too,
# but that they do the same on the issue is REASONED; 0.10.0 warned on them, 72 rules of 138.

_ADDR_Q = ("datamodel dataset = vend_raw\n| filter xdm.event.type = \"SIGN_IN\"\n"
           "| alter remote_ip = coalesce(xdm.target.ipv4, xdm.source.ipv4),\n"
           "        local_ip = if(xdm.target.ipv4 != null, xdm.source.ipv4, null),\n"
           "        src_text = to_string(xdm.source.ipv4),\n"
           "        remote_if = if(xdm.target.ipv4 != null, xdm.target.ipv4, xdm.source.ipv4),\n"
           "        remote_first = coalesce(xdm.source.ipv4, xdm.target.ipv4),\n"
           "        remote_text = to_string(coalesce(xdm.target.ipv4, xdm.source.ipv4))\n"
           "| alter remote_copy = remote_ip\n"
           "| fields xdm.source.ipv4, xdm.target.ipv4, remote_ip, local_ip, src_text, remote_if,"
           " remote_first, remote_copy, remote_text\n")


@pytest.mark.parametrize("local,remote,warned", [
    ("xdm.source.ipv4", "remote_ip", True),          # the observed defect: fallback to the source
    ("src_text", "remote_ip", True),                 # Local IP built as the source, unconditionally
    ("xdm.source.ipv4", "remote_copy", True),        # the fallback read through an alias
    ("xdm.source.ipv4", "remote_text", True),        # and through to_string()
    ("xdm.source.ipv4", "xdm.source.ipv4", False),   # the same path under both keys: REASONED
    ("xdm.source.ipv4", "remote_if", False),         # an if() fallback: REASONED, not observed
    ("xdm.source.ipv4", "remote_first", False),      # the source FIRST is not a fallback
    ("local_ip", "remote_ip", False),                # Local IP set only when there is a far end
    ("xdm.source.ipv4", "xdm.target.ipv4", False),   # two different paths
    (None, "remote_ip", False),                      # Local IP undeclared: the fix for a sign-in
])
def test_one_address_on_both_sides_is_warned_only_in_the_observed_shape(local, remote, warned):
    fields = {"action_remote_ip": remote}
    if local:
        fields["action_local_ip"] = local
    doc = {"name": "r", "xql_query": _ADDR_Q, "mapping_strategy": "CUSTOM",
           "alert_fields": fields}
    hits = _codes(LC.correlation_warnings(doc), "WARN-CORR-ADDRESS-BOTH-SIDES")
    assert bool(hits) is warned, hits
    if warned:
        assert "xdm.source.ipv4" in hits[0] and "falls back to the same path" in hits[0]
        assert "map the caller ONCE, under Remote IP" in hits[0]
        assert "NOT KNOWN: whether leaving Local IP undeclared" in hits[0]
        assert "REASONED: that the Local IP declaration" in hits[0]
    assert not _codes(LC.correlation_problems(doc), "WARN-CORR-ADDRESS-BOTH-SIDES")


def test_the_address_fixture_is_a_query_the_linter_accepts():
    """A fixture the linter refuses pins nothing: `remote_copy` once read `remote_ip` in the alter
    that introduced it, which ERR-CORR-SAME-STAGE-READ refuses as having no value there yet."""
    doc = {"name": "r", "xql_query": _ADDR_Q, "mapping_strategy": "CUSTOM",
           "alert_fields": {"action_remote_ip": "remote_copy"}}
    assert not _codes(LC.correlation_problems(doc), "ERR-CORR-SAME-STAGE-READ")


_FALLBACK_HEAD = "datamodel dataset = vend_raw\n| filter xdm.event.type = \"SIGN_IN\"\n"


@pytest.mark.parametrize("tail,warned", [
    # The later operand read the way Local IP is read: through to_string(), an alias that is
    # never projected, and a coalesce() whose first operand carries the path.
    ("| alter remote_ip = coalesce(xdm.target.ipv4, to_string(xdm.source.ipv4))\n", True),
    ("| alter remote_ip = coalesce(to_string(xdm.target.ipv4), to_string(xdm.source.ipv4))\n",
     True),
    ("| alter remote_ip = coalesce(xdm.target.ipv4, coalesce(xdm.source.ipv4, xdm.x.ipv4))\n",
     True),
    ("| alter src = xdm.source.ipv4\n| alter remote_ip = coalesce(xdm.target.ipv4, src)\n", True),
    # Every later operand, not just the second or the last, and a fallback nested in the first.
    ("| alter remote_ip = coalesce(xdm.target.ipv4, xdm.x.ipv4, xdm.source.ipv4)\n", True),
    ("| alter remote_ip = coalesce(xdm.target.ipv4, xdm.source.ipv4, xdm.x.ipv4)\n", True),
    ("| alter remote_ip = coalesce(coalesce(xdm.target.ipv4, xdm.source.ipv4), xdm.x.ipv4)\n",
     True),
    ("| alter remote_ip = coalesce(xdm.target.ipv4, XDM.SOURCE.IPV4)\n", True),
    # The source first is the same value under two keys; nested, it still is.
    ("| alter remote_ip = coalesce(coalesce(xdm.source.ipv4, xdm.x.ipv4), xdm.target.ipv4)\n",
     False),
])
def test_the_fallback_is_read_in_every_spelling(tail, warned):
    for stage in ("| fields remote_ip, xdm.source.ipv4\n",
                  "| comp count() as n by remote_ip, xdm.source.ipv4\n"):
        doc = {"name": "r", "xql_query": _FALLBACK_HEAD + tail + stage,
               "alert_fields": {"action_local_ip": "xdm.source.ipv4",
                                "action_remote_ip": "remote_ip"}}
        assert bool(LC.address_both_sides_warnings(doc)) is warned, (tail, stage)


def test_a_remote_ip_renamed_by_fields_is_read():
    """0.10.0 read a renamed column through the query model; the first 0.10.3 read only alters,
    and `| fields rip as remote_ip` fell silent."""
    doc = {"name": "r", "xql_query": _FALLBACK_HEAD
           + "| alter rip = coalesce(xdm.target.ipv4, xdm.source.ipv4)\n"
             "| fields rip as remote_ip, xdm.source.ipv4\n",
           "alert_fields": {"action_local_ip": "xdm.source.ipv4", "action_remote_ip": "remote_ip"}}
    assert len(LC.address_both_sides_warnings(doc)) == 1


_ADDR_COLS_Q = ("datamodel dataset = vend_raw\n| filter xdm.event.type = \"SIGN_IN\"\n"
                "| alter remote_ipv4 = if(xdm.target.ipv4 != null, xdm.target.ipv4,"
                " xdm.source.ipv4)\n"
                "| comp values(xdm.source.ipv4) as source_ipv4s, count() as n"
                " by xdm.source.user.username, remote_ipv4\n")


@pytest.mark.parametrize("column", ["source_ipv4s", "remote_ipv4", "REMOTE_IPV4"])
def test_the_same_column_under_both_keys_is_no_longer_warned(column):
    """0.10.0 warned here, on alert_fields alone, and it was 72 of the pack repository's 138
    rules: a comp aggregate, an if()-built alter, a bare path. None was the observed shape, and
    that one column under both keys does on the issue what the fallback did is REASONED. The
    owner narrowed the warning to what was seen on 2026-10-27."""
    doc = {"name": "r", "xql_query": _ADDR_COLS_Q, "mapping_strategy": "CUSTOM",
           "alert_fields": {"action_local_ip": column.lower(), "action_remote_ip": column}}
    assert _codes(LC.correlation_warnings(doc), "WARN-CORR-ADDRESS-BOTH-SIDES") == []


def test_two_different_columns_of_unreadable_lineage_are_silent():
    doc = {"name": "r", "xql_query": _ADDR_COLS_Q,
           "alert_fields": {"action_local_ip": "source_ipv4s", "action_remote_ip": "remote_ipv4"}}
    assert LC.address_both_sides_warnings(doc) == []


def test_one_address_on_both_sides_abstains_when_the_model_does(monkeypatch, fresh_flow_cache):
    """With the model unread there is no lineage to read a fallback from, so it abstains, and
    the same column under both keys, which 0.10.0 judged without lineage, abstains too."""
    monkeypatch.setattr(LC, "_lexical_ambiguity", lambda q: "forced for the test")
    doc = {"name": "r", "xql_query": _ADDR_Q,
           "alert_fields": {"action_local_ip": "xdm.source.ipv4",
                            "action_remote_ip": "remote_ip"}}
    assert LC.address_both_sides_warnings(doc) == []
    doc["alert_fields"]["action_remote_ip"] = "xdm.source.ipv4"
    assert LC.address_both_sides_warnings(doc) == []


# WARN-CORR-REALTIME-SHAPE

@pytest.mark.parametrize("q,extra,says", [
    ("datamodel dataset = vend_raw\n| filter xdm.event.type = \"x\"\n"
     "| comp count() as n by xdm.source.user.username\n", {}, "['comp']"),
    ("datamodel dataset = vend_raw\n| fields xdm.event.id\n", {}, "no `filter` stage"),
    ("datamodel dataset = vend_raw\n| filter xdm.event.type = \"x\"\n"
     "| alter t = parse_epoch(\"%s\", xdm.event.type)\n", {}, "['parse_epoch']"),
    ("datamodel dataset = vend_raw\n| filter xdm.event.type = \"x\"\n"
     "| alter a = json_extract_scalar_array(xdm.event.type, \"$.a\")\n", {},
     "['json_extract_scalar_array']"),
    ("config timeframe = 1h\n| datamodel dataset = vend_raw\n| filter xdm.event.type = \"x\"\n",
     {}, "config timeframe"),
    (_MIRROR_Q, {"crontab": "*/10 * * * *"}, "crontab '*/10 * * * *'"),
    (_MIRROR_Q, {"search_window": "1 hours"}, "search_window '1 hours'"),
])
def test_a_real_time_rule_outside_the_documented_limits_is_warned(q, extra, says):
    doc = _mirror(q, **extra)
    hits = _codes(LC.correlation_warnings(doc), "WARN-CORR-REALTIME-SHAPE")
    assert len(hits) == 1 and says in hits[0], hits
    assert "DOCUMENTED list, not a tested one" in hits[0]
    assert not _codes(LC.correlation_problems(doc), "WARN-CORR-REALTIME-SHAPE")


@pytest.mark.parametrize("q,extra", [
    (_MIRROR_Q, {}),
    ("config case_sensitive = false\n| datamodel dataset = vend_raw\n"
     "| filter xdm.event.type = \"x\"\n| fields xdm.event.id\n", {}),
    ("datamodel dataset = vend_raw\n// | comp count() as n parse_epoch(\n"
     "| filter xdm.event.type = \"parse_epoch(x)\"\n| fields xdm.event.id\n", {}),
    ("datamodel dataset = vend_raw\n| filter xdm.event.type = \"x\"\n"
     "| comp count() as n by xdm.source.user.username\n",
     {"execution_mode": "SCHEDULED", "crontab": "*/10 * * * *", "search_window": "1 hours"}),
    ("dataset = vend_raw\n| filter xdm.event.type = \"x\"\n", {"execution_mode": None}),
])
def test_what_the_real_time_check_leaves_alone(q, extra):
    """The documented list itself, `config case_sensitive`, a stage word or function name in a
    comment or a literal, and any rule that is not REAL_TIME."""
    assert LC.realtime_shape_warnings(_mirror(q, **extra)) == []


def test_the_new_warnings_reach_the_cli_at_warning_severity(tmp_path, monkeypatch, capsys):
    import json as _json
    doc = _mirror(_MIRROR_Q.replace("| filter", "| sort desc _time\n| filter"),
                  alert_fields={"action_remote_ip": "remote_ip",
                                "action_local_ip": "xdm.source.ipv4"})
    code, out = _run_cli(tmp_path, monkeypatch, capsys, doc, "--format", "json")
    sev = {f["text"].split(":")[0]: f["severity"] for f in _json.loads(out)["findings"]}
    assert sev.get("WARN-CORR-REALTIME-SHAPE") == "warning"
    assert sev.get("WARN-CORR-ADDRESS-BOTH-SIDES") == "warning"


# INFO-CORR-STANDING-CONDITION on a rule that is not scheduled

def test_a_standing_condition_on_a_real_time_rule_speaks_of_records_not_runs():
    doc = _snap_doc('xdm.target.resource.sub_type = "no_expiry"', execution_mode="REAL_TIME",
                    crontab=None, search_window=None)
    note = LC.standing_condition_notices(doc, _SNAP)[0]
    assert "each time a record is ingested after a suppression lapse" in note
    assert "crontab" not in note and "first run" not in note
    off = _snap_doc('xdm.target.resource.sub_type = "no_expiry"', execution_mode="REAL_TIME",
                    crontab=None, search_window=None, suppression_enabled=False)
    note = LC.standing_condition_notices(off, _SNAP)[0]
    assert "each time a record is ingested" in note and "on every run" not in note


# External Grouping: the confirmed keys and the shipped two-stage guard
#
# The query is invented, shaped on the pack-building session's shipped mirror. A rule mapping the
# vendor's parent id must lint clean under both modes, and the one-stage form, where the Name reads
# the Id the same `alter` introduces, must stay refused.

_EXT_Q = ("// Suppression: xdm.event.id is the vendor's alert id, unique per alert.\n"
          "datamodel dataset = vend_raw\n"
          '| filter xdm.observer.type in ("productA", "productB")\n'
          '| alter mirror_severity = if(xdm.alert.severity = "High", "High", "Low"),\n'
          '        ext_incident_id = if(to_string(vend_raw.incidentId) != "",\n'
          "                             to_string(vend_raw.incidentId), null)\n"
          '| alter ext_incident_source = if(ext_incident_id != null, "Vendor IncidentID", null)\n'
          "| fields _time, xdm.event.id, xdm.alert.name, xdm.alert.severity, mirror_severity,\n"
          "         ext_incident_id, ext_incident_source, xdm.*\n")
_EXT_FIELDS = {"xdm_case_grouping_external_artifact_id": "ext_incident_id",
               "xdm_case_grouping_external_artifact_name": "ext_incident_source",
               "action_remote_ip": "xdm.source.ipv4"}


def _ext(q=_EXT_Q, **extra):
    doc = {"name": "r", "xql_query": q, "execution_mode": "SCHEDULED", "crontab": "*/10 * * * *",
           "search_window": "10 minutes", "suppression_enabled": True,
           "suppression_duration": "24 hours", "suppression_fields": ["xdm.event.id"],
           "severity": "User Defined", "user_defined_severity": "mirror_severity",
           "alert_category": "Infiltration", "mapping_strategy": "CUSTOM",
           "alert_fields": dict(_EXT_FIELDS)}
    doc.update(extra)
    return doc


@pytest.mark.parametrize("mode", [{}, {"execution_mode": "REAL_TIME", "crontab": None,
                                       "search_window": None}])
def test_the_external_grouping_keys_and_the_two_stage_guard_lint_clean(mode):
    doc = _ext(**mode)
    channel = []
    assert LC.correlation_problems(doc, None) == []
    assert LC.alert_mapping_declaration_problems(doc, None) == []
    assert LC.alert_mapping_coverage_problems(doc, None) == []
    assert LC.suppression_notices(doc, None, channel) == [] and channel == []
    assert LC.shape_notices(doc, None) == []
    assert [w for w in LC.correlation_warnings(doc, None)
            if not w.startswith("WARN-CORR-REALTIME-SHAPE")] == []


def test_the_external_grouping_name_read_in_the_ids_own_stage_is_refused():
    one_stage = _EXT_Q.replace("null)\n| alter ext_incident_source",
                               "null),\n        ext_incident_source")
    assert one_stage != _EXT_Q
    problems = LC.correlation_problems(_ext(one_stage), None)
    assert any(p.startswith("ERR-CORR-SAME-STAGE-READ") and "'ext_incident_source'" in p
               for p in problems)


# --- 0.12.0: the Decision values block, v1 -------------------------------------------------------
#
# The contract between a rule and an Agentic Response prompt that reads its issue, defined in
# references/alert-field-mapping.md, "The Decision values block, a prompt's contract". Every rule
# here is fictional: an API token's failing sign-ins on an ExamplePack dataset.

_DV_Q = ("dataset = examplepack_audit_raw\n"
         "| filter event_kind = \"token_auth\" and outcome = \"failure\"\n"
         "| comp count() as failures by token_name, token_state, source_known\n"
         "| fields token_name, token_state, source_known, failures\n")
_DV_PROSE = ("Sign-ins with the API token $token_name failed $failures times. Check whether the "
             "token was rotated or revoked.")
_DV_BLOCK = "Decision values: token state $token_state; failure count $failures; source known none."
_DV = "WARN-CORR-DECISION-VALUES"


def _dv(description):
    return _rule(_DV_Q, alert_description=description)


def _dv_codes(description):
    return [w.split(":", 1)[0] for w in LC.correlation_warnings(_dv(description))
            if w.startswith(_DV)]


def test_the_decision_values_constants_are_the_contracts():
    """cortex-platform-agentic-response defines the same two names with the same values for its
    reader, and a calling workflow's test compares the two; these are their values here."""
    assert LC.DECISION_VALUES_LABEL == "Decision values:"
    assert LC.DECISION_VALUES_DELIMITER == "; "


def test_a_conforming_decision_values_block_lints_clean():
    doc = _dv(f"{_DV_PROSE} {_DV_BLOCK}")
    assert LC.decision_values_warnings(doc) == []
    assert LC.correlation_warnings(doc) == []
    # The whole description may be the block, a key may be one word, a value may be a dotted
    # `$name`, and a multi-line description may put the block on a line of its own.
    for text in ("Decision values: state $token_state.",
                 "Failed. Decision values: source address $xdm.source.ipv4; state none.",
                 f"{_DV_PROSE}\n{_DV_BLOCK}\n"):
        assert LC.decision_values_warnings(_dv(text)) == [], text


def test_no_block_no_finding():
    """The check runs only when the description carries the label, exactly: a later version's
    label, a near-miss in case, a description with no block and one that is not text are not
    read."""
    for text in (_DV_PROSE, f"{_DV_PROSE} Decision values v2: token state $token_state.",
                 f"{_DV_PROSE} decision values: token state $token_state.", None, 42):
        assert LC.decision_values_warnings(_dv(text)) == [], text
    assert LC.decision_values_warnings({"alert_name": _DV_BLOCK}) == []
    assert LC.decision_values_warnings(None) == []


def test_the_label_twice_warns():
    text = f"{_DV_PROSE} Decision values: token state $token_state. {_DV_BLOCK}"
    codes = _dv_codes(text)
    assert f"{_DV}-LABEL" in codes
    label = [w for w in LC.decision_values_warnings(_dv(text)) if w.startswith(f"{_DV}-LABEL")]
    assert len(label) == 1 and "2 times" in label[0]
    # The last is the block, so the earlier one is prose a reader can take for it.
    assert f"{_DV}-KEY-IN-PROSE" in codes


@pytest.mark.parametrize("text, why", [
    (f"{_DV_PROSE} {_DV_BLOCK} Escalate if unsure.", "follows the block's closing full stop"),
    (f"{_DV_PROSE} {_DV_BLOCK[:-1]}", "has no closing full stop"),
    (f"Sign-ins failed for {_DV_BLOCK}", "does not start a sentence"),
])
def test_a_block_that_is_not_last_warns(text, why):
    found = [w for w in LC.decision_values_warnings(_dv(text))
             if w.startswith(f"{_DV}-NOT-LAST")]
    assert len(found) == 1 and why in found[0], found
    # Text after the block is not also reported as a malformed entry.
    assert f"{_DV}-ENTRY" not in _dv_codes(text)


def test_a_duplicate_key_warns_case_aside():
    text = (f"{_DV_PROSE} Decision values: token state $token_state; failure count $failures; "
            "Token State none.")
    found = [w for w in LC.decision_values_warnings(_dv(text))
             if w.startswith(f"{_DV}-DUPLICATE-KEY")]
    assert len(found) == 1 and "entries 1 and 3" in found[0], found


def test_a_key_that_begins_another_is_a_duplicate_as_a_reader_sees_it():
    """A reader looking for `: token ` finds the entry `token state $token_state` first."""
    text = f"{_DV_PROSE} Decision values: token state $token_state; token $token_name."
    found = [w for w in LC.decision_values_warnings(_dv(text))
             if w.startswith(f"{_DV}-DUPLICATE-KEY")]
    assert len(found) == 1 and "'token'" in found[0] and "'token state'" in found[0], found


@pytest.mark.parametrize("block, why", [
    ("Decision values: token state $token_state; ; failure count $failures.", "is empty"),
    ("Decision values: token state $token_state; .", "is empty"),
    ("Decision values: .", "the block carries no entry"),
    ("Decision values: token state $token_state;failure count $failures.", "in its key"),
    ("Decision values: token state $token_state, failure count $failures.", "in its key"),
    ("Decision values: token state $token_state; $failures.", "no key or no value"),
    ("Decision values: token  state $token_state.", "single spaces"),
    ("Decision values: token state $token_state;\nfailure count $failures.", "single spaces"),
    ("Decision values: source known none;.", "a literal carrying a `;`"),
    ("Decision values: token state $token_state).", "not a `$name` substitution alone"),
])
def test_a_malformed_entry_warns(block, why):
    found = [w for w in LC.decision_values_warnings(_dv(f"{_DV_PROSE} {block}"))
             if w.startswith(f"{_DV}-ENTRY")]
    assert len(found) == 1 and why in found[0], found


def test_a_first_entry_with_no_space_after_the_label_warns():
    text = f"{_DV_PROSE} Decision values:token state $token_state."
    found = [w for w in LC.decision_values_warnings(_dv(text)) if w.startswith(f"{_DV}-ENTRY")]
    assert len(found) == 1 and "no space" in found[0], found


def test_a_delimited_key_in_the_prose_before_the_block_warns():
    """The defect the contract exists for: a key phrase in prose and again in the block. Only
    a DELIMITED form is reported, because a reader never matches a bare key phrase."""
    text = (f"Reason: token state changed; failure count rose for $token_name. {_DV_BLOCK}")
    found = [w for w in LC.decision_values_warnings(_dv(text))
             if w.startswith(f"{_DV}-KEY-IN-PROSE")]
    assert len(found) == 2, found
    assert "': token state '" in found[0] and "'; failure count '" in found[1]
    # Case aside, as keys are compared.
    assert _dv_codes(f"Reason: Token State changed. {_DV_BLOCK}") == [f"{_DV}-KEY-IN-PROSE"]
    bare = (f"The token state changed and the failure count rose for $token_name. {_DV_BLOCK}")
    assert LC.decision_values_warnings(_dv(bare)) == []


def test_the_cli_reports_a_decision_values_finding_as_a_warning(tmp_path, monkeypatch, capsys):
    """A rule in use may carry a block written before the form was: a warning, never a refusal."""
    import json as _json
    doc = _dv(f"{_DV_PROSE} Decision values: token state $token_state; ; source known none.")
    code, out = _run_cli(tmp_path, monkeypatch, capsys, doc, "--format", "json")
    found = [f for f in _json.loads(out)["findings"] if f["text"].startswith(_DV)]
    assert [f["severity"] for f in found] == ["warning"]
    # The exit status is what the rest of the rule earns, block or no block.
    plain, _ = _run_cli(tmp_path, monkeypatch, capsys, _dv(_DV_PROSE), "--format", "json")
    assert code == plain
