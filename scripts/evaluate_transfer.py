"""Compare four frozen modes on independent Grafana logs and the existing app baseline."""
import argparse
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path

from logwatch.classification import CLASSES, clean_text, load_classifier
from logwatch.core import normalize
from scripts.evaluate_profiles import digest, event_metrics, primary
from scripts.replay_incidents import CLIENT, ExpectedIncident, Scenario, Step, evaluate, select_templates


GRAFANA_SCENARIOS = (
    Scenario('ordinary_activity', (Step(0, 'organization_read'), Step(8, 'viewer_profile'), Step(18, 'viewer_search'))),
    Scenario('expected_no_session', tuple(Step(t, 'expected_no_session') for t in (0, 8, 16, 24, 32, 40))),
    Scenario('isolated_rejection', (Step(0, 'wrong_password_once'), Step(10, 'viewer_denied_admin'))),
    Scenario('login_failures', tuple(Step(t, 'wrong_password_once') for t in (0, 10, 20, 30, 40)),
             (ExpectedIncident('brute_force', 'grafana', CLIENT, 0, 40),)),
    Scenario('access_denials', tuple(Step(t, 'viewer_denied_admin') for t in (0, 10, 20, 30, 40)),
             (ExpectedIncident('forbidden_access', 'grafana', CLIENT, 0, 40),)),
    Scenario('backend_outage_and_recovery', (Step(0, 'organization_read'), Step(10, 'database_unavailable'),
                                              Step(20, 'database_recovered')),
             (ExpectedIncident('database_unavailable', 'grafana', 'dependency', 10, 10),)),
)

GITEA_SCENARIOS = (
    Scenario('ordinary_http_traffic', (Step(0, 'version'), Step(5, 'repository_search'), Step(10, 'expected_missing_repository'))),
    Scenario('expected_no_session', tuple(Step(t, 'expected_no_session') for t in (0, 10, 20, 30, 40))),
    Scenario('repeated_failed_authentication', tuple(Step(t, 'wrong_password') for t in (0, 10, 20, 30, 40)),
             (ExpectedIncident('brute_force', 'gitea', CLIENT, 0, 40),)),
    Scenario('repeated_access_denials', tuple(Step(t, 'admin_users_denied' if t % 20 == 0 else 'admin_organizations_denied')
                                                for t in (0, 10, 20, 30, 40)),
             (ExpectedIncident('forbidden_access', 'gitea', CLIENT, 0, 40),)),
)


def validate_captures(captures):
    if len({corpus['run_id'] for corpus in captures}) != len(captures):
        raise ValueError('Grafana captures must come from different runs')
    if len({corpus['image_id'] for corpus in captures}) != 1:
        raise ValueError('Compare captures from the same pinned Grafana image')
    for corpus in captures:
        rows = corpus['rows']
        if len({row['action'] for row in rows}) != len(rows) or len(rows) != corpus['scenario_count']:
            raise ValueError('The capture contains duplicate or missing actions')
        if {row['label'] for row in rows} != set(CLASSES):
            raise ValueError('Every capture must include the four target classes')
        for row in rows:
            parsed = normalize(row['raw'], use_event_time=False)
            original = json.loads(row['raw']['log'])
            if (parsed['service'] != 'grafana' or row['service'] != 'grafana' or parsed['message'] != row['message']
                    or parsed.get('http_status') != row['http_status'] or parsed.get('route') != row['path']
                    or row['run_id'] != corpus['run_id'] or not original.get('referer', '').endswith('/' + row['id'].replace(':', '/'))):
                raise ValueError(f"Capture provenance does not match raw log for {row['action']}")
    return [row for corpus in captures for row in corpus['rows']]


def fallback_contribution(context_only, with_ml):
    pending = [prediction for prediction in context_only['predictions'] if prediction['predicted'] == 'unknown']
    by_id = {prediction['id']: prediction for prediction in with_ml['predictions']}
    comparisons = [by_id[p['id']] for p in pending]
    attempted = [prediction for prediction in comparisons if prediction['decision_source'] == 'ml_fallback']
    return {'rows_without_context_decision': len(pending), 'ml_attempted': len(attempted),
            'correct_non_unknown': sum(p['predicted'] != 'unknown' and p['predicted'] == p['expected'] for p in attempted),
            'incorrect_non_unknown': sum(p['predicted'] != 'unknown' and p['predicted'] != p['expected'] for p in attempted),
            'still_unknown_after_ml': sum(p['predicted'] == 'unknown' for p in attempted),
            'excluded_from_fallback': len(pending) - len(attempted)}


def gitea_results(paths, classifiers, training_text):
    results = {}
    seen_runs = set()
    for path in paths:
        corpus = json.loads(path.read_bytes())
        version, run = corpus['gitea_version'], corpus['run_id']
        if run in seen_runs or '@sha256:' not in corpus['image']:
            raise ValueError('Gitea evaluations require distinct runs from fixed images')
        seen_runs.add(run)
        rows = corpus['rows']
        actions = {row['action'] for row in rows}
        if len(actions) != len(rows) or not {step.action for scenario in GITEA_SCENARIOS for step in scenario.steps} <= actions:
            raise ValueError(f'Gitea {version}: duplicated or missing actions')
        for row in rows:
            parsed = normalize(row['raw'], use_event_time=False)
            if (parsed['service'] != 'gitea' or row['run_id'] != run or parsed['message'] != row['message']
                    or row['trace'] not in parsed['message'] or f", {row['http_status']} " not in parsed['message']):
                raise ValueError(f"Gitea capture provenance failed for {row['action']}")
        phrases = {clean_text(row['message']) for row in rows}
        if phrases & training_text:
            raise ValueError(f'Gitea {version} normalized messages overlap earlier corpora')
        if version in results:
            raise ValueError(f'Duplicate Gitea version {version}; keep each version in its own report')
        template = {row['action']: {'gitea': row} for row in rows}
        metrics = {}
        rejected_ids = {row['id'] for row in rows if row['expected_rejection']}
        context_missing = {row['id'] for row in rows if row['context_sufficiency'] == 'credential_reason_missing'}
        for mode, classifier in classifiers.items():
            assessment = event_metrics(rows, classifier)
            supported = [score['f1'] for score in assessment['classes'].values() if score['support']]
            assessment['macro_f1_supported_classes'] = sum(supported) / len(supported)
            assessment['expected_rejection_false_alarms'] = sum(prediction['id'] in rejected_ids and
                prediction['predicted'] not in ('normal', 'unknown') for prediction in assessment['predictions'])
            assessment['unknown_on_missing_credential_reason'] = sum(prediction['id'] in context_missing and
                prediction['predicted'] == 'unknown' for prediction in assessment['predictions'])
            assessment['incident_replay'] = evaluate(template, classifier, GITEA_SCENARIOS)
            metrics[mode] = assessment
        results[version] = {'capture_sha256': digest(path), 'image': corpus['image'], 'run_id': run,
                            'label_counts': Counter(row['label'] for row in rows), 'distinct_normalized_messages': len(phrases),
                            'missing_credential_reason': len(context_missing), 'expected_rejections': len(rejected_ids),
                            'events': metrics,
                            'fallback_contribution': fallback_contribution(metrics['context_only'], metrics['context_plus_ml'])}
    return results


def compare(args):
    captures = [json.loads(path.read_bytes()) for path in args.captures]
    grafana_rows = validate_captures(captures)
    if len({row['id'] for row in grafana_rows}) != len(grafana_rows):
        raise ValueError('Duplicate Grafana record IDs')
    reference = json.loads(args.reference.read_bytes())
    reference_rows = primary(reference, 'control')
    training = [json.loads(line) for line in args.training.read_bytes().splitlines() if line.strip()]
    phrases = {clean_text(row['message']) for row in grafana_rows}
    earlier_text = {clean_text(row['message']) for row in [*training, *reference_rows]}
    cross_overlap = phrases & earlier_text
    if cross_overlap:
        raise ValueError('A Grafana message overlaps the earlier corpus after normalization')

    classifiers = {name: load_classifier(mode, args.model) for name, mode in
                   (('text_rules', 'rules'), ('text_ml', 'hybrid'), ('context_only', 'context-only'), ('context_plus_ml', 'contextual'))}
    results = {}
    for name, rows in (('demo_reference', reference_rows), ('grafana', grafana_rows)):
        metrics = {mode: event_metrics(rows, classifier) for mode, classifier in classifiers.items()}
        results[name] = {'label_counts': Counter(row['label'] for row in rows),
                         'distinct_normalized_messages': len({clean_text(row['message']) for row in rows}),
                         'events': metrics,
                         'fallback_contribution': fallback_contribution(metrics['context_only'], metrics['context_plus_ml'])}
    for mode, classifier in classifiers.items():
        results['demo_reference']['events'][mode]['incident_replay'] = evaluate(select_templates(reference), classifier)
        suite = []
        for corpus in captures:
            templates = {row['action']: {'grafana': row} for row in corpus['rows']}
            suite.append({'run_id': corpus['run_id'], **evaluate(templates, classifier, GRAFANA_SCENARIOS)})
        results['grafana']['events'][mode]['incident_replay'] = {
            **{key: sum(run[key] for run in suite) for key in ('matched', 'missed', 'unexpected')}, 'runs': suite}
    return {'model_sha256': digest(args.model), 'classifier_versions': {mode: classifier.name for mode, classifier in classifiers.items()},
            'input_sha256': {'demo_reference': digest(args.reference), 'training_reference': digest(args.training),
                             'grafana_captures': {path.name: digest(path) for path in args.captures}},
            'grafana_version': captures[0]['grafana_version'], 'grafana_run_count': len(captures),
            'grafana_scenario_manifest': [asdict(scenario) for scenario in GRAFANA_SCENARIOS], 'results': results,
            'gitea_by_version': gitea_results(getattr(args, 'gitea', []), classifiers, earlier_text | phrases),
            'limitations': ['Independent producer, but controlled requests and repeated templates, not operational traffic',
                            'No new Grafana context rules or model training. Grafana uses the existing text fallback',
                            'Incident replay uses synthetic repetitions and timing of the captured records',
                            'Gitea versions repeat the same HTTP probes; the Gitea suite does not include a database outage',
                            'Macro-F1 uses the four target classes. Unknown remains an abstention, not normal']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--captures', type=Path, nargs='+', default=[Path('data/corpus/grafana-transfer.json'),
                                                                    Path('data/corpus/grafana-transfer-repeat.json')])
    parser.add_argument('--reference', type=Path, default=Path('data/corpus/profile-control.json'))
    parser.add_argument('--training', type=Path, default=Path('data/ml/corpus.jsonl'))
    parser.add_argument('--gitea', type=Path, nargs='+', default=[])
    parser.add_argument('--model', type=Path, default=Path('data/ml/model.json'))
    parser.add_argument('--output', type=Path, default=Path('data/experiments/grafana-ablation.json'))
    args = parser.parse_args()
    report = compare(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(json.dumps({'output': str(args.output), 'analyses': {name: {
                      mode: {'macro_f1': round(result['macro_f1'], 3), 'unknown_rate': result['unknown_rate'],
                             **{key: result['incident_replay'][key] for key in ('matched', 'missed', 'unexpected')}}
                      for mode, result in split['events'].items()} for name, split in report['results'].items()},
                      'fallback_on_grafana': report['results']['grafana']['fallback_contribution'],
                      'gitea': {version: {mode: {'macro_f1_supported': round(result['macro_f1_supported_classes'], 3),
                                                  'unknown_rate': result['unknown_rate'],
                                                  'incidents': result['incident_replay']['matched']}
                                          for mode, result in split['events'].items()}
                                for version, split in report['gitea_by_version'].items()}}))


if __name__ == '__main__':
    main()
