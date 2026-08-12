from pathlib import Path
import csv
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "training_samples.csv"

class PhishingMLEngine:
    def __init__(self):
        self.pipeline = Pipeline([
            ("tfidf", TfidfVectorizer(lowercase=True, ngram_range=(1, 2), max_features=5000, strip_accents="unicode")),
            ("model", LogisticRegression(max_iter=1200, class_weight="balanced", random_state=42))
        ])
        self.ready = False
        self._train()

    def _train(self):
        texts, labels = [], []
        with open(DATA_PATH, "r", encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                texts.append(row["text"])
                labels.append(int(row["label"]))
        if len(texts) >= 8 and len(set(labels)) >= 2:
            self.pipeline.fit(texts, labels)
            self.ready = True

    def phishing_probability(self, text):
        if not self.ready or not text.strip():
            return 0.0
        return float(self.pipeline.predict_proba([text])[0][1])
