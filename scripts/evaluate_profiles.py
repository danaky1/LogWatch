"""Compare frozen classifiers on separate, captured demo log formats."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from logwatch.classification import CLASSES, clean_text, load_classifier, predict_event
from logwatch.core import normalize
from scripts.replay_incidents import evaluate, select_templates


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def primary(corpus, style):
    # Check all pairs, including the repeated infrastructure formats retained as context.
    select_templates(corpus)
    rows = [row for row in corpus['rows'] if row['service'] == 'demo-app']
    if not rows or {row['label'] for row in rows} != set(CLASSES):
        raise ValueError(f'{style}: every target class must appear in application logs')
    proxies = {row['app_event_id']: row for row in corpus['rows'] if row['service'] == 'nginx'}
    if len(proxies) != len(rows):
        raise ValueError(f'{style}: a proxy/app pair is missing')
    for row in rows:
        payload = json.loads(row['raw']['log'])
        proxy = proxies.get(row['id'])
        if payload.get('log_style') != style or payload.get('message') != row['message']:
            raise ValueError(f'{style}: application log format or raw message mismatch')
        if not proxy or any(proxy[key] != row[key] for key in ('action_id', 'http_status', 'label')):
            raise ValueError(f'{style}: proxy and app disagree')
    if any(row['run_id'] != corpus['run_id'] for row in corpus['rows']):
        raise ValueError(f'{style}: a row belongs to a different run')
    return rows


def predict_rows(rows, classifier):
    predictions = []
    for row in rows:
        decision = predict_event(classifier, normalize(row['raw'], use_event_time=False))
        predictions.append({'id': row['id'], 'service': row['service'], 'action': row['action'], 'message': row['message'],
                            'expected': row['label'], 'predicted': decision['category'],
                            'decision_source': decision.get('decision_source'), 'decision_reason': decision.get('decision_reason'),
                            'confidence': decision.get('confidence'), 'model_version': decision.get('model_version'),
                            'model_threshold': decision.get('model_threshold')})
    return predictions


def event_metrics(rows, classifier):
    predictions = predict_rows(rows, classifier)
    scores = {}
    for label in CLASSES:
        tp = sum(p['expected'] == p['predicted'] == label for p in predictions)
        fp = sum(p['expected'] != label and p['predicted'] == label for p in predictions)
        fn = sum(p['expected'] == label and p['predicted'] != label for p in predictions)
        scores[label] = {'support': tp + fn, 'precision': tp / (tp + fp) if tp + fp else 0.0,
                         'recall': tp / (tp + fn) if tp + fn else 0.0,
                         'f1': 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0}
    normal = [p for p in predictions if p['expected'] == 'normal']
    false_alarm = sum(p['predicted'] not in ('normal', 'unknown') for p in normal)
    return {'sample_count': len(rows), 'macro_f1': sum(s['f1'] for s in scores.values()) / len(scores),
            'unknown_rate': sum(p['predicted'] == 'unknown' for p in predictions) / len(rows),
            'false_alarm_rate_on_normal': false_alarm / len(normal), 'classes': scores, 'predictions': predictions}


def compare(args):
    datasets = {'development': args.development, 'control': args.control}
    corpora = {style: json.loads(path.read_bytes()) for style, path in datasets.items()}
    rows = {style: primary(corpus, style) for style, corpus in corpora.items()}
    earlier = json.loads(args.reference.read_bytes())['rows']
    synthetic = [json.loads(line) for line in args.training.read_bytes().splitlines() if line.strip()]
    earlier_text = {clean_text(r['message']) for r in earlier + synthetic}
    groups = {style: {clean_text(r['message']) for r in records} for style, records in rows.items()}
    run_ids = [corpus['run_id'] for corpus in corpora.values()]
    actions = [{row['action_id'] for row in corpus['rows']} for corpus in corpora.values()]
    if len(set(run_ids)) != len(run_ids) or actions[0] & actions[1]:
        raise ValueError('Development and control must come from distinct runs and actions')
    if groups['control'] & groups['development'] or any(group & earlier_text for group in groups.values()):
        raise ValueError('Canonical application text overlaps an earlier corpus or the other profile')

    classifiers = {'rules': load_classifier('rules'), 'hybrid': load_classifier('hybrid', args.model)}
    if args.include_context:
        classifiers['contextual'] = load_classifier('contextual', args.model)
    splits = ('development',) if args.development_only else ('development', 'control')
    results = {}
    for split in splits:
        corpus = corpora[split]
        templates = select_templates(corpus)
        infrastructure = {source: [row for row in corpus['rows'] if row['service'] == source]
                          for source in ('nginx', 'postgresql')}
        results[split] = {'run_id': corpus['run_id'], 'sources_in_capture': dict(Counter(r['service'] for r in corpus['rows'])),
                          'evaluated_source': 'demo-app', 'unique_primary_messages': len(groups[split]),
                          'classifiers': {name: {'events': event_metrics(rows[split], classifier),
                                                'incident_replay': evaluate(templates, classifier),
                                                'source_diagnostics': {source: predict_rows(records, classifier)
                                                                       for source, records in infrastructure.items()}}
                                          for name, classifier in classifiers.items()}}
    return {'protocol': 'controlled-format-holdout-v1', 'model_sha256': digest(args.model),
            'inputs_sha256': {name: digest(path) for name, path in {**datasets, 'reference': args.reference,
                                                                    'training': args.training}.items()},
            'limitations': ['Separate captured runs and distinct canonical app messages from two prewritten formats',
                            'Same application and scenario design, small sample, no production generalization',
                            'Nginx and PostgreSQL are retained as scenario context. Repeated native formats are excluded from primary event metrics',
                            'Incident replay uses simulated intervals and repeat counts. Its metrics are distinct from live latency',
                            'Unmatched rule predictions remain unknown; no remapping to normal'],
            'results': results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--development', type=Path, default=Path('data/corpus/profile-development.json'))
    parser.add_argument('--control', type=Path, default=Path('data/corpus/profile-control.json'))
    parser.add_argument('--reference', type=Path, default=Path('data/corpus/multiservice-first.json'))
    parser.add_argument('--training', type=Path, default=Path('data/ml/corpus.jsonl'))
    parser.add_argument('--model', type=Path, default=Path('data/ml/model.json'))
    parser.add_argument('--output', type=Path, default=Path('data/experiments/profile-comparison.json'))
    parser.add_argument('--include-context', action='store_true')
    parser.add_argument('--development-only', action='store_true')
    args = parser.parse_args()
    report = compare(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    summary = {split: {name: [round(r['events']['macro_f1'], 3), r['incident_replay']['matched']]
                       for name, r in value['classifiers'].items()} for split, value in report['results'].items()}
    print(json.dumps({'output': str(args.output), 'macro_f1_and_matched_incidents': summary}))


if __name__ == '__main__':
    main()
