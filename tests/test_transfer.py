import json
import unittest
from datetime import datetime, timezone

from logwatch.classification import ContextClassifier, predict_event
from logwatch.core import normalize
from scripts.evaluate_transfer import fallback_contribution


class TextFallback:
    name = 'test-model'

    def predict(self, message):
        return {'category': 'dependency_unavailable', 'confidence': 0.8, 'classifier': self.name}


class TransferTests(unittest.TestCase):
    def test_grafana_json_keeps_native_error_and_context(self):
        line = json.dumps({'msg': 'Request Completed', 'error': 'Backend connection refused', 'status': 401,
                           'method': 'GET', 'path': '/api/org', 'remote_addr': '', 'level': 'error',
                           't': datetime.now(timezone.utc).isoformat()})
        wrapper = {'service': 'grafana', 'log': line, 'container_id': 'fixture'}
        event = normalize(wrapper)
        self.assertEqual(event['message'], 'Request Completed: Backend connection refused')
        self.assertEqual((event['http_status'], event['route'], event['source_ip']), (401, '/api/org', 'unknown'))
        self.assertEqual(json.loads(event['raw']), wrapper)

    def test_context_modes_diverge_only_on_eligible_text_fallback(self):
        context, combined = ContextClassifier(), ContextClassifier(TextFallback())
        known = {'service': 'demo-app', 'method': 'GET', 'route': '/me', 'http_status': 401, 'message': 'Not signed in'}
        new = {**known, 'service': 'grafana'}
        for classifier in (context, combined):
            self.assertEqual(predict_event(classifier, known)['category'], 'normal')
            self.assertEqual(predict_event(classifier, {**known, 'service': 'nginx'})['decision_source'], 'abstention')
        self.assertEqual(predict_event(context, new)['category'], 'unknown')
        self.assertEqual(predict_event(combined, new)['decision_source'], 'ml_fallback')

    def test_fallback_metrics_keep_wrong_predictions_and_abstentions_separate(self):
        def row(identifier, predicted, source=None):
            return {'id': identifier, 'predicted': predicted, 'expected': 'normal', 'decision_source': source}

        original = {'predictions': [row(n, 'unknown') for n in range(4)] + [row(4, 'normal')]}
        replacement = {'predictions': [row(0, 'normal', 'ml_fallback'), row(1, 'unknown', 'ml_fallback'),
                                      row(2, 'access_denied', 'ml_fallback'), row(3, 'unknown', 'abstention'), row(4, 'normal')]}
        self.assertEqual(fallback_contribution(original, replacement), {
            'rows_without_context_decision': 4, 'ml_attempted': 3, 'correct_non_unknown': 1,
            'incorrect_non_unknown': 1, 'still_unknown_after_ml': 1, 'excluded_from_fallback': 1})
