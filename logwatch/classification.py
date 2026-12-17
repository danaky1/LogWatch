"""Rule baseline and inspectable JSON-model inference without pickle or sklearn."""
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path

CLASSES = ("normal", "authentication_failure", "access_denied", "dependency_unavailable")


def clean_text(message):
    text = message.lower()
    text = re.sub(r"\b(?:[0-9a-f]{8}-[0-9a-f-]{27,})\b", " uuid ", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", " ip ", text)
    text = re.sub(r"\d+", " num ", text)
    return " ".join(text.split())


def rule_category(message):
    text = message.lower()
    for phrase, category in (("authentication failed", "authentication_failure"),
                             ("access denied", "access_denied"),
                             ("database connection failed", "dependency_unavailable")):
        if phrase in text:
            return category
    return "unknown"


class RuleClassifier:
    name = "rules-v1"

    def predict(self, message):
        category = rule_category(message)
        return {"category": category, "confidence": None, "classifier": self.name,
                "decision_source": "rules", "decision_reason": "no_phrase_match" if category == "unknown" else "phrase_match"}


class ModelClassifier:
    """TF-IDF character ngrams + multinomial logistic regression, JSON format v1."""
    def __init__(self, path):
        raw = Path(path).read_bytes()
        model = json.loads(raw)
        if model.get("format") != "logwatch-tfidf-logreg-v1" or model.get("classes") != sorted(CLASSES):
            raise ValueError("Unsupported model format/classes")
        self.vocabulary = model["vocabulary"]
        self.idf = model["idf"]
        self.coefficients = model["coefficients"]
        self.intercepts = model["intercepts"]
        self.threshold = model["threshold"]
        self.classes = model["classes"]
        size = len(self.vocabulary)
        if not size or set(self.vocabulary.values()) != set(range(size)):
            raise ValueError("Invalid model vocabulary")
        if len(self.idf) != size or len(self.coefficients) != len(self.classes) or len(self.intercepts) != len(self.classes):
            raise ValueError("Invalid model dimensions")
        if not 0 <= self.threshold <= 1 or any(len(row) != size for row in self.coefficients):
            raise ValueError("Invalid model weights/threshold")
        if not all(math.isfinite(x) for row in [self.idf, self.intercepts, *self.coefficients] for x in row):
            raise ValueError("Non-finite model weights")
        self.name = "hybrid-" + hashlib.sha256(raw).hexdigest()[:12]

    def probabilities(self, message):
        text = clean_text(message)
        counts = Counter(text[i:i + n] for n in range(3, 6) for i in range(len(text) - n + 1))
        features = {self.vocabulary[token]: (1 + math.log(count)) * self.idf[self.vocabulary[token]]
                    for token, count in counts.items() if token in self.vocabulary}
        norm = math.sqrt(sum(x * x for x in features.values()))
        if not norm:
            return None
        scores = [bias + sum(weights[index] * value / norm for index, value in features.items())
                  for weights, bias in zip(self.coefficients, self.intercepts)]
        peak = max(scores)
        exp = [math.exp(score - peak) for score in scores]
        total = sum(exp)
        return [value / total for value in exp]

    def predict(self, message):
        probabilities = self.probabilities(message)
        confidence = max(probabilities) if probabilities else 0.0
        category = self.classes[probabilities.index(confidence)] if probabilities and confidence >= self.threshold else "unknown"
        return {"category": category, "confidence": confidence, "classifier": self.name,
                "decision_source": "ml", "decision_reason": "no_features" if probabilities is None else
                ("below_threshold" if category == "unknown" else "above_threshold"),
                "model_version": self.name, "model_threshold": self.threshold}


class ContextClassifier:
    """Use protocol fields only where the source and their meaning are known."""
    app_failures = {
        ('POST', '/login', 401): 'authentication_failure',
        ('GET', '/admin', 403): 'access_denied',
        ('GET', '/db', 503): 'dependency_unavailable',
    }
    app_successes = {
        ('GET', '/', 200), ('POST', '/login', 200), ('POST', '/logout', 200),
        ('POST', '/register', 201), ('GET', '/me', 200), ('GET', '/me', 401),
        ('GET', '/admin', 200), ('GET', '/db', 200), ('GET', '/other', 404),
    }

    def __init__(self, model=None, *, legacy=False):
        self.model = model
        self.legacy = legacy
        version = 'v1' if legacy else 'v2'
        self.name = f'context-{version}-{model.name}' if model is not None else f'context-only-{version}'

    def predict_event(self, event):
        service = event['service']
        category = 'unknown'
        if service == 'demo-app':
            key = event.get('method'), event.get('route'), event.get('http_status')
            category = 'normal' if key in self.app_successes else self.app_failures.get(key, 'unknown')
            reason = 'unknown_http_contract' if all(key) else 'missing_http_context'
            may_fallback = not self.legacy or not all(key)
        elif service == 'postgresql':
            if event.get('sqlstate') == '28P01':
                category = 'authentication_failure'
            reason, may_fallback = 'postgresql_text_excluded', False
        elif service == 'nginx':
            reason, may_fallback = 'proxy_access_log_excluded', False
        else:
            reason, may_fallback = 'unmapped_source', True
        if category != 'unknown':
            return {'category': category, 'confidence': None, 'classifier': self.name,
                    'decision_source': 'context', 'decision_reason': 'known_source_contract'}
        if may_fallback and self.model is not None:
            prediction = self.model.predict(event['message'])
            return {**prediction, 'classifier': self.name, 'decision_source': 'ml_fallback',
                    'decision_reason': reason + ':' + prediction.get('decision_reason', 'predicted')}
        return {'category': category, 'confidence': None, 'classifier': self.name,
                'decision_source': 'abstention', 'decision_reason': reason}


def predict_event(classifier, event):
    if hasattr(classifier, 'predict_event'):
        return classifier.predict_event(event)
    return classifier.predict(event['message'])


def load_classifier(mode="rules", model_path=None):
    if mode == "rules":
        return RuleClassifier()
    if mode == "hybrid" and model_path:
        return ModelClassifier(model_path)
    if mode in ('context-only', 'context-only-v1'):
        return ContextClassifier(legacy=mode.endswith('-v1'))
    if mode in ('contextual', 'contextual-v1') and model_path:
        return ContextClassifier(ModelClassifier(model_path), legacy=mode.endswith('-v1'))
    raise ValueError("Use CLASSIFIER_MODE=rules, context-only, hybrid or contextual with MODEL_PATH for model modes")
