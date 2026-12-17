import unittest

from logwatch.classification import RuleClassifier
from scripts.replay_incidents import CLIENT, ExpectedIncident, Scenario, Step, replay


class IncidentReplayTests(unittest.TestCase):
    templates = {'login': {'demo-app': {'message': 'Authentication failed'},
                           'nginx': {'message': 'HTTP 401'}}}

    def test_measures_first_detection_even_if_evidence_grows(self):
        scenario = Scenario('login', tuple(Step(t, 'login') for t in (0, 10, 20, 30, 40, 50)),
                            (ExpectedIncident('brute_force', 'demo-app', CLIENT, 0, 40),))
        result = replay(scenario, self.templates, RuleClassifier())
        match, = result['matches']
        self.assertEqual(match['observed']['evidence_count'], 6)
        self.assertEqual(match['delay_from_onset_seconds'], 40)
        self.assertEqual(match['delay_after_eligibility_seconds'], 0)
        self.assertEqual(result['unexpected'], [])

    def test_premature_card_is_unexpected_and_does_not_cover_expected_card(self):
        scenario = Scenario('premature', tuple(Step(t, 'login') for t in (0, 10, 20, 30, 40, 50)),
                            (ExpectedIncident('brute_force', 'demo-app', CLIENT, 0, 50),))
        result = replay(scenario, self.templates, RuleClassifier())
        self.assertEqual(result['matches'], [])
        self.assertEqual(len(result['missed']), 1)
        self.assertEqual(result['unexpected'][0]['first_seen_seconds'], 40)
