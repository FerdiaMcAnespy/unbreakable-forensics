"""Synthetic fixtures, the validation suite, trial scoring and the counting rules."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .. import cli as _cli  # _open and hash_file are looked up here so tests can patch them
from .. import tool_id
from ..caselog import CaseLog
from ..scanner import ENCODINGS
from .common import EXIT_CHANGED, EXIT_FAIL, EXIT_OK, EXIT_USAGE, OVERWRITE_HELP, _check_out, _encodings, _image_args


def cmd_synth(args) -> int:
    from ..synth import build_fixture
    from ..synth_sms import build_sms_fixture

    if args.sms:
        if args.decay_range is not None:
            print("error: --decay-range does not apply to the SMS fixture", file=sys.stderr)
            return EXIT_USAGE
        manifest = build_sms_fixture(args.out, seed=args.seed, blank=args.blank)
        extra = f"{len(manifest['sms'])} SMS PDUs"
    else:
        manifest = build_fixture(args.out, seed=args.seed, blank=args.blank, decay_range=args.decay_range)
        extra = f"{len(manifest['images'])} images"
    print(f"wrote {args.out} ({Path(args.out).stat().st_size:,} bytes), SHA-256 {manifest['image_sha256']}")
    print(f"wrote {args.out}.manifest.json: {len(manifest['artefacts'])} seeds, {len(manifest['decoys'])} decoys, {extra}")
    return EXIT_OK


def cmd_validate(args) -> int:
    from ..validate import write_validation

    result = write_validation(args.out, keep=args.keep, seed=args.seed, seeds_commit=args.seeds_from_commit,
                              test_results=args.test_results or ())
    for check in result["checks"]:
        print(f"{check['id']} {check['result']:<4} {check['requirement']}")
        if check["result"] != "pass":
            print(f"      {check['detail']}")
    for name, counts in result["assessment_totals"].items():
        print(f"criteria, {name}: {counts['met']} met, {counts['not met']} not met, {counts['not tested']} not tested")
    print(f"wrote {Path(args.out) / 'assessment.md'} (not tested is never counted as met)")
    print(f"{'PASS' if result['passed'] else 'FAIL'}: wrote {Path(args.out) / 'validation.md'}")
    return EXIT_OK if result["passed"] else EXIT_FAIL


def cmd_score(args) -> int:
    from ..score import append_results_csv, load_manifest, score_image, score_markdown

    out = _check_out(args.out, args.overwrite)
    image = _cli._open(args)
    manifest = load_manifest(args.manifest)
    out.mkdir(parents=True, exist_ok=True)  # only once the image and manifest have been accepted
    before = _cli.hash_file(image.path, ("sha256",))
    sha = before["sha256"]
    log = CaseLog(out)
    log.append("score-start", image=image.path, sha256=sha, manifest=str(args.manifest), manifest_sha256=_cli.hash_file(args.manifest, ("sha256",))["sha256"])
    result = score_image(image, manifest, with_patterns=not args.no_patterns, encodings=args.encodings)
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    result["image_sha256"] = sha
    result["integrity"] = {"before": before, "after": after, "unchanged": unchanged}
    (out / "score.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out / "score.md").write_text(score_markdown(result), encoding="utf-8")
    if args.results_csv:
        append_results_csv(result, args.results_csv, sha)
    s = result["summary"]
    log.append(
        "score-finish",
        sha256_after=after["sha256"],
        unchanged=unchanged,
        recall=s["recall"],
        pattern_recall=s["pattern_recall"],
        decoys_found=s["decoys_found"],
    )
    print(f"literal recall {s['found']}/{s['planted']}, pattern recall {s['pattern_found']}/{s['pattern_eligible']}, decoys found {s['decoys_found']}")
    print(f"wrote {out / 'score.md'}")
    if not unchanged:
        print("ERROR: the image hash changed during scoring", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_rules(args) -> int:
    from ..rules import evaluate, rules_markdown, sms_messages, write_hits_csv
    from ..score import load_manifest

    out = _check_out(args.out, args.overwrite)
    image = _cli._open(args)
    manifest = load_manifest(args.manifest)
    if args.window < 0:
        raise ValueError("--window must be 0 or more")
    if not sms_messages(manifest):
        raise ValueError("the manifest has no planted sms_received artefact")
    out.mkdir(parents=True, exist_ok=True)  # only once the image and manifest have been accepted
    before = _cli.hash_file(image.path, ("sha256",))
    manifest_sha = _cli.hash_file(args.manifest, ("sha256",))["sha256"]
    log = CaseLog(out)
    log.append("rules-start", image=image.path, sha256=before["sha256"], manifest=str(args.manifest), manifest_sha256=manifest_sha, window_s=args.window)
    result = evaluate(image, manifest, window=args.window)
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    result.update(tool=tool_id(), image_sha256=before["sha256"], manifest_sha256=manifest_sha, integrity={"before": before, "after": after, "unchanged": unchanged})
    (out / "rules.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out / "rules.md").write_text(rules_markdown(result), encoding="utf-8")
    write_hits_csv(result, out / "rules_hits.csv")
    log.append("rules-finish", sha256_after=after["sha256"], unchanged=unchanged, hits=len(result["hits"]))
    for r in result["messages"]:
        print(
            f"{r['message']}: token {r['token_hits']}; sender (a) {r['sender_hits_a']}, (b) {r['sender_hits_b']}; "
            f"time (a) {r['time_hits_a']}, (b) {r['time_hits_b']}"
        )
    print(f"wrote {out / 'rules.md'}")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_accuracy(args) -> int:
    """Build the labelled synthetic corpus in OUT/corpus, run every finder on it and write the accuracy table."""
    from ..corpus import build_corpus
    from ..score import combine_accuracy, score_corpus, seeds_from_commit, write_accuracy
    from ..validate import _git_commit

    out = _check_out(args.out)
    sealed = args.seeds_from_commit
    if sealed is not None and args.seed is not None:
        raise ValueError("--seed and --seeds-from-commit cannot be given together: a run has one kind of seed")
    # The sealed seeds are worked out, and a bad hash refused, before anything is written.
    seeds = seeds_from_commit(sealed) if sealed is not None else [2026 if args.seed is None else args.seed]
    folders = [out / f"seed-{index:02d}" for index in range(len(seeds))] if sealed is not None else [out]
    out.mkdir(parents=True, exist_ok=True)
    log = CaseLog(out)
    if sealed is not None:
        log.append("accuracy-start", seeds_from_commit=sealed.lower(), seeds=seeds, kind="synthetic")
    else:
        log.append("accuracy-start", seed=seeds[0], kind="synthetic")
    commit, unchanged, results = _git_commit(), True, []
    for seed, folder in zip(seeds, folders):
        manifests = build_corpus(folder / "corpus", seed=seed)
        result = score_corpus(folder / "corpus")
        result["commit"] = commit
        same = all(_cli.hash_file(folder / "corpus" / m["image"], ("sha256",))["sha256"] == m["image_sha256"]
                   for m in manifests.values())
        result["integrity"] = {"corpus_images_unchanged": same}
        unchanged = unchanged and same
        if sealed is not None:
            write_accuracy(result, folder)
        results.append(result)
    if sealed is not None:
        result = combine_accuracy(results, sealed, commit)
        result["commit"] = commit
        result["integrity"] = {"corpus_images_unchanged": unchanged}
    write_accuracy(result, out)
    log.append("accuracy-finish", commit=result["commit"], unchanged=unchanged,
               right=sum(r["right"] for r in result["finders"].values()), planted=sum(r["planted"] for r in result["finders"].values()))
    for name, row in result["finders"].items():
        print(f"{name:<10} planted {row['planted']:>3}  right {row['right']:>3}  wrong {row['wrong']:>2}  silent {row['silent']:>2}  "
              f"extra {row['extra']:>3}  near misses reported {row['near_misses_reported']}/{row['near_misses']}")
    if sealed is not None:
        print(f"synthetic corpus, {len(seeds)} sealed seeds from commit {sealed.lower()}; counts added up over the "
              "seeds; not a detection rate for a phone")
        if result["sealed_seeds"]["commit_is_the_running_code"] != "yes":
            print(f"warning: is that commit the running code: {result['sealed_seeds']['commit_is_the_running_code']} "
                  f"(running: {commit}); a scored run takes its seeds from the commit it runs at")
    else:
        print(f"synthetic corpus, seed {seeds[0]}; not a detection rate for a phone")
    print(f"wrote {out / 'accuracy.md'}")
    if not unchanged:
        print("ERROR: a corpus image changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def add_accuracy(sub) -> None:
    p = sub.add_parser("accuracy", help="measure each finder on a labelled synthetic corpus (counts, precision and recall)")
    p.add_argument("--out", required=True, help="new folder for the corpus and the tables")
    p.add_argument("--seed", type=int, help="one development seed (default 2026); not an outcome")
    p.add_argument("--seeds-from-commit", metavar="HASH",
                   help="the scored run: derive the 10 sealed seeds from this full commit hash (40 hexadecimal "
                        "characters) by the rule in the guide, and record the hash and the seeds")
    p.set_defaults(func=cmd_accuracy)


def add_synth(sub) -> None:
    p = sub.add_parser("synth", help="build a synthetic LiME fixture with a manifest")
    p.add_argument("out")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--blank", action="store_true", help="background only, no seeds")
    p.add_argument("--decay-range", type=int, help="simulate bit rot in this range")
    p.add_argument("--sms", action="store_true", help="build the SMS fixture (PDUs and GSM 7-bit packed text) instead")
    p.set_defaults(func=cmd_synth)


def add_validate(sub) -> None:
    p = sub.add_parser("validate", help="run the validation suite and write the validation report")
    # Not my validation records: that folder is the historical record, rewritten only on purpose with --out (3.0 review).
    p.add_argument("--out", default=".validation",
                   help="folder for the validation report (default .validation)")
    p.add_argument("--keep", help="keep fixtures in this folder")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--seeds-from-commit", metavar="HASH",
                   help="run the accuracy check (V19) on the 10 sealed seeds of this full commit hash, as the "
                        "accuracy command derives them; without it the development seed is used and criterion "
                        "AC-05-S2 is not tested")
    p.add_argument("--test-results", nargs="+", metavar="FILE",
                   help="pytest --junitxml result files (one per Python version); the tests each criterion names "
                        "are looked up in every file. Without them a criterion that names tests is not tested")
    p.set_defaults(func=cmd_validate)


def add_score(sub) -> None:
    p = sub.add_parser("score", help="score an image against a trial manifest")
    _image_args(p)
    p.add_argument("--manifest", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--no-patterns", action="store_true", help="literal recall only")
    p.add_argument("--encodings", type=_encodings, default=ENCODINGS)
    p.add_argument("--results-csv", help="append one row per artefact to this CSV")
    p.set_defaults(func=cmd_score)


def add_rules(sub) -> None:
    p = sub.add_parser("rules", help="counting rules (a) and (b) for planted SMS in plain search")
    _image_args(p)
    p.add_argument("--manifest", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--window", type=int, default=5, help="seconds either side of the planted second (protocol decision 10: 5)")
    p.set_defaults(func=cmd_rules)
